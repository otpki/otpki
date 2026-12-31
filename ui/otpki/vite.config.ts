import { exec } from 'node:child_process';
import type { ClientRequest, IncomingMessage, ServerResponse } from 'node:http';
import { networkInterfaces } from 'node:os';
import type { DetailedPeerCertificate, TLSSocket } from 'node:tls';
import { promisify } from 'node:util';

import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import tailwindcss from '@tailwindcss/vite';
import basicSSL from '@vitejs/plugin-basic-ssl';
import { playwright } from '@vitest/browser-playwright';
import { type LicenseInfo, licensePlugin } from 'rolldown-license-plugin';
import type { Plugin, ViteDevServer } from 'vite';
import { defineConfig } from 'vitest/config';

import spdxLicenseTexts from '../spdx-licenses.json' with { type: 'json' };

const backend = process.env.BACKEND_SERVER_URL || 'http://localhost:15580'; //app port
const baseUrl = normalizeBasePath(process.env.BASE_URL ?? '/ui');

// Aggregating git version info
const pexec = promisify(exec);
const hasBranchEnv = !!process.env.GIT_BRANCH?.trim();
const hasHashEnv = !!process.env.GIT_HASH?.trim();
const hasTagEnv = !!process.env.GIT_TAG?.trim();

function normalizeBasePath(value: string): '' | `/${string}` {
	if (value === '') {
		return '';
	}
	return value.startsWith('/') ? (value as `/${string}`) : `/${value}`;
}

const canonicalLicenseTexts = spdxLicenseTexts as Record<string, string>;

// Some packages declare an SPDX license in package.json but ship no
// LICENSE file in their tarball, fall back to the "assumed" license text.
function fallbackLicenseText(license: string): string {
	return license
		.replace(/^\(|\)$/g, '')
		.split(/\s+AND\s+/i)
		.map((id) => canonicalLicenseTexts[id.trim()] ?? '')
		.filter(Boolean)
		.join('\n\n');
}

function formatLicenses(deps: LicenseInfo[]): string {
	return deps
		.map(({ name, version, license, licenseText }) => {
			const label = license ? ` (${license})` : '';
			return `=== ${name}@${version}${label} ===\n\n${licenseText || fallbackLicenseText(license)}`;
		})
		.join('\n\n');
}

const results =
	!hasBranchEnv || !hasHashEnv || !hasTagEnv
		? await Promise.allSettled([
				pexec('git symbolic-ref --short HEAD'),
				pexec('git rev-parse --short HEAD'),
				pexec('git tag --points-at HEAD | head -n 1')
			])
		: [];

const branchValue = hasBranchEnv
	? process.env.GIT_BRANCH!.trim()
	: results[0] && results[0].status === 'fulfilled'
		? results[0].value.stdout.trim()
		: '';
const gitHashValue = hasHashEnv
	? process.env.GIT_HASH!.trim()
	: results[1] && results[1].status === 'fulfilled'
		? results[1].value.stdout.trim()
		: '';
const gitTagValue = hasTagEnv
	? process.env.GIT_TAG!.trim()
	: results[2] && results[2].status === 'fulfilled'
		? results[2].value.stdout.trim()
		: '';
const versionValue = gitTagValue || branchValue;

const branch = JSON.stringify(versionValue);
const gitHash = JSON.stringify(gitHashValue);
const sourceDateEpoch = process.env.SOURCE_DATE_EPOCH?.trim();
const now =
	sourceDateEpoch && Number.isFinite(Number(sourceDateEpoch))
		? new Date(Number(sourceDateEpoch) * 1000)
		: new Date();

function toPem(raw: Buffer): string {
	const body = raw
		.toString('base64')
		.match(/.{1,64}/g)
		?.join('\n');
	return `-----BEGIN CERTIFICATE-----\n${body ?? ''}\n-----END CERTIFICATE-----\n`;
}

function getClientCertificateHeader(req: IncomingMessage): string | undefined {
	const socket = req.socket as TLSSocket;
	if (typeof socket.getPeerCertificate !== 'function') return undefined;

	const peer = socket.getPeerCertificate(true) as DetailedPeerCertificate;
	if (!peer || !peer.raw) return undefined;

	const chainPem: string[] = [];
	const seen = new Set<string>();
	let current: DetailedPeerCertificate | undefined = peer;

	while (current?.raw) {
		const fingerprint =
			current.fingerprint256 && current.fingerprint256.length > 0
				? current.fingerprint256
				: current.raw.toString('base64');
		if (seen.has(fingerprint)) break;
		seen.add(fingerprint);

		chainPem.push(toPem(current.raw));
		if (!current.issuerCertificate || current.issuerCertificate === current)
			break;
		current = current.issuerCertificate;
	}

	if (chainPem.length === 0) return undefined;

	return encodeURIComponent(chainPem.join(''));
}

type ProxyServerLike = {
	on(
		event: 'proxyReq',
		listener: (proxyReq: ClientRequest, req: IncomingMessage) => void
	): void;
};

function setClientCertificateHeader(proxy: ProxyServerLike) {
	proxy.on('proxyReq', (proxyReq: ClientRequest, req: IncomingMessage) => {
		proxyReq.removeHeader('X-Client-Certificate');
		const certHeader = getClientCertificateHeader(req);
		if (certHeader) {
			proxyReq.setHeader('X-Client-Certificate', certHeader);
		}
	});
}

const redirectRootPlugin = (baseUrl: string): Plugin => ({
	name: 'redirect-root',
	configureServer(server: ViteDevServer) {
		server.middlewares.use(
			(req: IncomingMessage, res: ServerResponse, next: () => void) => {
				// only redirect requests to the exact root path
				if (req.url === '/') {
					// perform a permanent redirect (301) to the base URL
					res.writeHead(301, {
						Location: baseUrl,
						'Cache-Control': 'no-cache'
					});
					res.end();
					return;
				}
				next();
			}
		);
	}
});

export default defineConfig({
	resolve: {
		// needed for plugins
		preserveSymlinks: true
	},
	define: {
		__VERSION__: `${branch}`,
		__GITHASH__: `${gitHash}`,
		__PUBYEAR__: `${now.getFullYear()}`,
		__BACKEND__: JSON.stringify(backend)
	},
	plugins: [
		tailwindcss(),
		sveltekit({
			compilerOptions: {
				// Force runes mode for the project, except for libraries. Can be removed in svelte 6.
				runes: ({ filename }) =>
					filename.split(/[/\\]/).includes('node_modules') ? undefined : true,
				warningFilter: (warn) =>
					!warn.filename?.includes('node_modules') &&
					!warn.code.includes('state_referenced_locally')
			},
			adapter: adapter({
				fallback: '200.html',
				precompress: true
			}),
			paths: {
				base: baseUrl
			}
		}),
		basicSSL({
			name: 'Vite DEV Local Cert',
			domains: getIPAddresses()
		}),
		licensePlugin({
			done(deps, context) {
				context.emitFile({
					type: 'asset',
					fileName: 'THIRD_PARTY_LICENSES.txt',
					source: formatLicenses(deps)
				});
			}
		}),
		redirectRootPlugin(baseUrl)
	],
	test: {
		expect: { requireAssertions: true },
		projects: [
			{
				extends: './vite.config.ts',
				test: {
					name: 'client',
					browser: {
						enabled: true,
						provider: playwright(),
						instances: [{ browser: 'chromium', headless: true }]
					},
					include: ['src/**/*.svelte.{test,spec}.{js,ts}'],
					exclude: ['src/lib/server/**']
				}
			},

			{
				extends: './vite.config.ts',
				test: {
					name: 'server',
					environment: 'node',
					include: ['src/**/*.{test,spec}.{js,ts}'],
					exclude: ['src/**/*.svelte.{test,spec}.{js,ts}']
				}
			}
		]
	},
	server: {
		host: '0.0.0.0',
		https: {
			requestCert: true,
			rejectUnauthorized: false
		},
		proxy: {
			// runtime UI manifest served by the backend
			[`${baseUrl}/config.json`]: {
				target: backend,
				changeOrigin: false,
				secure: false,
				timeout: 60000,
				proxyTimeout: 60000,
				configure: (proxy) => {
					setClientCertificateHeader(proxy);
				}
			},
			// match any /<service>.v1.<full srv name> requests
			'^/(.+\\.)+v1\\..+': {
				target: backend,
				changeOrigin: false,
				followRedirects: true,
				autoRewrite: true,
				secure: false,
				timeout: 60000,
				proxyTimeout: 60000,
				configure: (proxy) => {
					setClientCertificateHeader(proxy);
					proxy.on('error', (err) => {
						console.log('proxy error:', err);
					});
					proxy.on('proxyRes', (proxyRes) => {
						if (proxyRes.statusCode === 307 || proxyRes.statusCode === 301) {
							const location = proxyRes.headers.location;
							if (location) {
								console.log(
									'WARNING: without a system trusted cert, 301/307 redirects will fail!'
								);
							}
						}
					});
				}
			},
			// proxy /v1/* requests to backend
			'/v1': {
				target: backend,
				changeOrigin: false,
				secure: false,
				timeout: 60000,
				proxyTimeout: 60000,
				configure: (proxy) => {
					setClientCertificateHeader(proxy);
				}
			},
			'/.well-known': {
				target: backend,
				changeOrigin: false,
				secure: false,
				timeout: 60000,
				proxyTimeout: 60000,
				configure: (proxy) => {
					setClientCertificateHeader(proxy);
				}
			},
			'/auth': {
				target: backend,
				changeOrigin: false,
				secure: false,
				timeout: 60000,
				proxyTimeout: 60000,
				configure: (proxy) => {
					setClientCertificateHeader(proxy);
				}
			}
		}
	}
});

function getIPAddresses(): string[] {
	const ifaces = networkInterfaces();
	const results = ['localhost', '127.0.0.1', '::1'];
	for (const nets of Object.values(ifaces)) {
		if (nets) {
			for (const net of nets) {
				const isIpV4 = net.family === 'IPv4';
				if (isIpV4 && !net.internal) {
					if (!results.includes(net.address)) {
						results.push(net.address);
					}
				}
			}
		}
	}
	return results;
}
