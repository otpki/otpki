import { error } from '@sveltejs/kit';

import { configureTransport } from '#lib/pki-query/transport';
import type { InstanceConfig } from '#lib/stores/instance.svelte';
import { resolve } from '$app/paths';

import type { LayoutLoad } from './$types';

export const ssr = false;
export const csr = true;
export const prerender = false;

// The runtime manifest is served by the backend at <base>/config.json and
// describes which services this instance runs. loading it here blocks the
// first render until the client's feature set is known.
export const load: LayoutLoad = async ({ fetch }) => {
	const res = await fetch(`${resolve('')}config.json`, {
		cache: 'no-store',
		redirect: 'error'
	});
	if (!res.ok) {
		throw error(503, 'Failed to load instance configuration');
	}
	const instance = (await res.json()) as InstanceConfig;
	configureTransport(instance.connect);
	return { instance };
};
