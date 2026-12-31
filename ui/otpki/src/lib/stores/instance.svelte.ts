import { getContext, setContext } from 'svelte';

import type { ConnectTransportConfig } from '#lib/pki-query/transport';
import { pluginRegistry } from '#lib/plugins/compiled';
import { findNavServices, type UIService } from '#lib/types/navigation/navbar';

// Symbol.for keeps the key stable across HMR module replacement
const CTX = Symbol.for('otpki.instance');

// Shape of the runtime manifest served at <base>/config.json by the backend.
export type InstanceConfig = {
	services?: Partial<Record<UIService, boolean>>;
	auth?: { enabled?: boolean };
	connect?: ConnectTransportConfig;
};

const ALL_SERVICES: readonly UIService[] = [
	'issuance',
	'enrollment',
	'validation'
];

export class InstanceState {
	#services = $state<Record<UIService, boolean>>({
		issuance: false,
		enrollment: false,
		validation: false
	});
	// Fail closed: a manifest without the flag is treated as auth-enabled so
	// the gate falls back to the login flow instead of an unauthed app.
	#authEnabled = $state(true);

	constructor(config?: InstanceConfig) {
		for (const svc of ALL_SERVICES) {
			this.#services[svc] = config?.services?.[svc] ?? false;
		}
		this.#authEnabled = config?.auth?.enabled ?? true;
	}

	get authEnabled(): boolean {
		return this.#authEnabled;
	}

	enabled(svc: UIService): boolean {
		return this.#services[svc];
	}

	// True when any of the required services is enabled. An empty/null
	// requirement is satisfied by any instance.
	allows(required?: readonly UIService[] | null): boolean {
		if (!required || required.length === 0) return true;
		return required.some((svc) => this.#services[svc]);
	}

	// Route-level gate mirroring the permission check: known routes carry a
	// service requirement (nav entries, unlisted routes, plugin paths)
	// unknown paths are allowed and fall through to the catch-all.
	pathAllowed(pathname: string): boolean {
		return this.allows(
			findNavServices(pathname) ??
				pluginRegistry.navigation.servicesForPath(pathname)
		);
	}
}

export function setInstanceContext(config?: InstanceConfig): InstanceState {
	return setContext(CTX, new InstanceState(config));
}

export function getInstanceContext(): InstanceState {
	return getContext<InstanceState>(CTX);
}
