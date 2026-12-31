import { error } from '@sveltejs/kit';

import { pluginRegistry } from '#lib/plugins/compiled';

import type { LayoutLoad } from './$types';

export const load: LayoutLoad = () => {
	if (!pluginRegistry.publishers.hasPlugins()) {
		error(404, 'Publishing is unavailable');
	}
};
