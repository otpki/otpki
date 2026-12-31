import type { Interceptor, Transport } from '@connectrpc/connect';
import { Code, ConnectError } from '@connectrpc/connect';
import { createConnectTransport } from '@connectrpc/connect-web';
import { DEV } from 'esm-env';

import { registry } from '#gen/registry';

// Connect client knobs sourced from the backend's ui config section, surfaced
// through <base>/config.json.
export type ConnectTransportConfig = {
	format?: 'bytes' | 'json';
	useHttpGet?: boolean;
};

let transportInstance: Transport | null = null;
let transportConfig: ConnectTransportConfig | undefined;
let unauthenticatedHandler: (() => void) | null = null;

// configureTransport applies the runtime manifest's connect flags. The root
// layout load calls it before first render, so it always lands before the
// first getTransport().
export function configureTransport(config?: ConnectTransportConfig): void {
	transportConfig = config;
}

export function setUnauthenticatedHandler(handler: (() => void) | null): void {
	unauthenticatedHandler = handler;
}

// Catches unauthenticated errors from RPC's
const authInterceptor: Interceptor = (next) => async (req) => {
	try {
		return await next(req);
	} catch (err) {
		if (err instanceof ConnectError && err.code === Code.Unauthenticated) {
			unauthenticatedHandler?.();
		}
		throw err;
	}
};

export function getTransport(): Transport {
	if (!transportInstance) {
		transportInstance = createConnectTransport({
			baseUrl: '/',
			useBinaryFormat: transportConfig?.format
				? transportConfig.format === 'bytes'
				: !DEV,
			useHttpGet: transportConfig?.useHttpGet ?? true,
			interceptors: [authInterceptor],
			jsonOptions: {
				registry
			}
		});
	}
	return transportInstance;
}
