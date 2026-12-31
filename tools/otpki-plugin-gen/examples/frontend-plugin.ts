import type { PluginRegistry } from '#lib/plugins/registry';

export function register(registry: PluginRegistry): void {
	registry.navigation.register({
		id: 'acme',
		label: 'ACME',
		href: '/protocols/acme'
	});
}
