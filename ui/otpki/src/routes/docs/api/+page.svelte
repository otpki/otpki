<script lang="ts">
	import { onMount } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import YAML from 'yaml';

	import { Progress } from '#lib/components/shadcn/ui/progress';
	import protoArchive from '#lib/gen/otpki-protos.tar.gz?url';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import {
		getPreferencesContext,
		type Preferences
	} from '#lib/stores/preferences.svelte';
	import { asset } from '$app/paths';

	setHeaderTitle('Documentation');
	const prefs = getPreferencesContext();
	let isLoading = $state(true);
	let loadingProgress = $state(10);
	let iframeElement: HTMLIFrameElement | null = $state(null);

	function mergeOpenAPI(...specs: string[]): string {
		const parsed = specs.map((s) => YAML.parse(s)) as Record<string, unknown>[];

		const merged: Record<string, unknown> = {
			openapi: '3.1.0',
			info: {
				title: 'OTPKI API',
				version: __VERSION__
			},
			paths: {},
			components: {},
			tags: [] as unknown[]
		};

		for (const spec of parsed) {
			if (spec?.paths) {
				merged.paths = {
					...(merged.paths as Record<string, unknown>),
					...(spec.paths as Record<string, unknown>)
				};
			}

			if (spec?.components) {
				for (const [k, v] of Object.entries(
					spec.components as Record<string, unknown>
				)) {
					if (v && typeof v === 'object' && !Array.isArray(v)) {
						(merged.components as Record<string, unknown>)[k] = {
							...((merged.components as Record<string, unknown>)[k] ?? {}),
							...(v as Record<string, unknown>)
						};
					} else {
						(merged.components as Record<string, unknown>)[k] = v;
					}
				}
			}

			if (Array.isArray(spec?.tags)) {
				(merged.tags as unknown[]).push(...(spec.tags as unknown[]));
			}
		}

		if (Array.isArray(merged.tags)) {
			const seen = new SvelteSet<string>();
			merged.tags = (merged.tags as { name?: unknown }[]).filter((t) => {
				const name = typeof t?.name === 'string' ? t.name : '';
				if (!name || seen.has(name)) return false;
				seen.add(name);
				return true;
			});
		}

		return YAML.stringify(merged);
	}

	const coreSpecModules = import.meta.glob(
		'/src/lib/gen/specs/**/*.openapi.yaml',
		{
			eager: true,
			query: '?raw',
			import: 'default'
		}
	);
	const pluginSpecModules = import.meta.glob(
		'/src/lib/gen/plugin-libs/**/gen/specs/**/*.openapi.yaml',
		{
			eager: true,
			query: '?raw',
			import: 'default'
		}
	);
	const allSpecModules = { ...coreSpecModules, ...pluginSpecModules };
	const rawSpecs = Object.entries(allSpecModules)
		.filter(
			([path, spec]) => !path.includes('/private/') && typeof spec === 'string'
		)
		.map(([, spec]) => spec as string);
	const activeSpecs = rawSpecs.filter((spec) => {
		const parsed = YAML.parse(spec) as Record<string, unknown> | undefined;
		const hasPaths =
			Object.keys((parsed?.paths as Record<string, unknown> | undefined) ?? {})
				.length > 0;
		const hasComponents =
			Object.keys(
				(parsed?.components as Record<string, unknown> | undefined) ?? {}
			).length > 0;

		return parsed && (hasPaths || hasComponents);
	});
	const combinedSpec = mergeOpenAPI(...activeSpecs);

	const scalarColors = {
		'background-1': 'background',
		'background-2': 'card',
		'background-3': 'muted',
		'background-accent': 'accent',
		'border-color': 'border',
		'color-1': 'foreground',
		'color-2': 'muted-foreground',
		'color-3': 'muted-foreground',
		'color-accent': 'info',
		'link-color': 'foreground',
		'sidebar-background-1': 'sidebar',
		'sidebar-border-color': 'sidebar-border',
		'sidebar-color-1': 'sidebar-foreground',
		'sidebar-item-active-background': 'sidebar-accent',
		'sidebar-item-hover-background': 'sidebar-accent'
	};

	/* eslint-disable no-useless-escape */
	const scalarFrame = (theme: Preferences['theme']) =>
		`
			<!DOCTYPE html>
			<html>
			<head>
				<meta charset="utf-8">
				<meta name="viewport" content="width=device-width, initial-scale=1">
				<script src="` +
		asset('scalar.js') +
		`"><\/script>
				<style>
					a[href="https://www.scalar.com"],
					a[href^="https://scalar.com/?utm_source=powered-by"] {
						display: none !important;
					}
					#otpki-proto-download {
						color: var(--scalar-link-color);
						display: inline-block;
						margin: 0 0.5px 0.5rem;
						font-weight: var(--scalar-link-font-weight, var(--scalar-semibold));
						line-height: 1.625;
						text-decoration: underline;
						text-decoration-color: color-mix(in srgb, currentColor 30%, transparent);
						text-decoration-thickness: 1px;
						text-underline-offset: 0.25rem;
					}
				</style>
			</head>
			<body style="margin: 0; padding: 0;">
				<div id="api-reference"></div>
				<script>
					window.addEventListener('load', () => {
						window.parent.postMessage({ type: 'scalar-progress', value: 50 }, '*');
						const spec = ${JSON.stringify(combinedSpec).replaceAll('<', '\\u003c')};
						window.Scalar.createApiReference('#api-reference', {
							content: spec,
							theme: 'default',
							layout: 'modern',
							showSidebar: true,
							showDeveloperTools: 'never',
							telemetry: false,
							proxyUrl: '',
							showOperationId: true,
							operationTitleSource: 'summary',
							orderRequiredPropertiesFirst: false,
							orderSchemaPropertiesBy: 'preserve',
							documentDownloadType: 'both',
							hideDarkModeToggle: true,
							forceDarkModeState: ${theme === 'system' ? 'undefined' : JSON.stringify(theme)},
							hideClientButton: true,
							persistAuth: false,
							defaultOpenFirstTag: true,
							expandAllParameters: true,
							agent: {
								disabled: true,
							},
							mcp: {
								disabled: true,
							},
							onLoaded: () => {
								if (document.getElementById('otpki-proto-download')) return;
								const link = document.createElement('a');
								link.id = 'otpki-proto-download';
								link.href = ${JSON.stringify(protoArchive)};
								link.download = 'otpki-protos.tar.gz';
								link.textContent = 'Download Protos (Recommended)';

								const reference = document.getElementById('api-reference');
								const downloads = reference.querySelector('.download-container');
								if (downloads) {
									downloads.before(link);
								} else {
									reference.before(link);
								}
							},
						});
						window.parent.postMessage({ type: 'scalar-loaded' }, '*');
					});
				<\/script>
			</body>
			</html>
		`;
	/* eslint-enable no-useless-escape */

	onMount(() => {
		const doc = iframeElement?.contentDocument;
		const syncColors = () => {
			if (!doc?.body) return;
			const colors = getComputedStyle(document.documentElement);
			for (const [scalarColor, token] of Object.entries(scalarColors)) {
				doc.body.style.setProperty(
					`--scalar-${scalarColor}`,
					colors.getPropertyValue(`--${token}`)
				);
			}
		};
		const themeObserver = new MutationObserver(syncColors);
		if (doc) {
			doc.open();
			doc.addEventListener('DOMContentLoaded', syncColors, { once: true });
			doc.write(scalarFrame(prefs.get('theme')));
			doc.close();
			themeObserver.observe(document.documentElement, {
				attributes: true,
				attributeFilter: ['class']
			});
		}
		// Simulate progress, but gets overridden by actual load state.
		const progressInterval = setInterval(() => {
			if (loadingProgress < 90) {
				loadingProgress += 10;
			}
		}, 200);

		// Listen for load confirmation
		const handleMessage = (e: MessageEvent) => {
			if (e.data?.type === 'scalar-progress') {
				loadingProgress = e.data.value;
			} else if (e.data?.type === 'scalar-loaded') {
				clearInterval(progressInterval);
				loadingProgress = 100;

				// Small delay for progress, makes transition smoother
				setTimeout(() => {
					isLoading = false;
				}, 300);
				window.removeEventListener('message', handleMessage);
			}
		};
		window.addEventListener('message', handleMessage);

		// Cleanup on unmount
		return () => {
			doc?.removeEventListener('DOMContentLoaded', syncColors);
			themeObserver.disconnect();
			clearInterval(progressInterval);
			window.removeEventListener('message', handleMessage);
		};
	});
</script>

<div class="relative h-full w-full">
	{#if isLoading}
		<div
			class="absolute inset-0 z-10 flex items-center justify-center bg-background/80"
		>
			<div class="w-full max-w-md px-8">
				<div class="mb-4 text-center">
					<p class="text-sm text-muted-foreground">
						Loading API Documentation...
					</p>
				</div>
				<Progress value={loadingProgress} max={100} class="h-2" />
			</div>
		</div>
	{/if}
	<iframe
		bind:this={iframeElement}
		id="openapispecs"
		title="API Documentation"
		class="h-full w-full border-0 {isLoading ? 'hidden' : ''}"
		referrerpolicy="same-origin"
		sandbox="allow-scripts allow-same-origin allow-downloads"
	></iframe>
</div>
