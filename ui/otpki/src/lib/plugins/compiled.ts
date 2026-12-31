import { registerAllPlugins } from '#lib/gen/plugins.gen';

import { PluginRegistry } from './registry';

export function createCompiledPluginRegistry(): PluginRegistry {
	const registry = new PluginRegistry();
	registerAllPlugins(registry);
	return registry;
}

export const pluginRegistry = createCompiledPluginRegistry();
