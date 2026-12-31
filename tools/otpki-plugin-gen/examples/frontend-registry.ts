export interface KeyDriverContribution {
	id: string;
	label: string;
	form: () => Promise<unknown>;
}

export interface NavigationContribution {
	id: string;
	label: string;
	href: string;
}

class ContributionRegistry<T extends { id: string }> {
	readonly #items = new Map<string, T>();

	register(item: T): void {
		if (this.#items.has(item.id)) {
			throw new Error(`duplicate plugin contribution: ${item.id}`);
		}
		this.#items.set(item.id, item);
	}

	get(id: string): T | undefined {
		return this.#items.get(id);
	}

	values(): readonly T[] {
		return [...this.#items.values()];
	}
}

export class PluginRegistry {
	readonly keyDrivers = new ContributionRegistry<KeyDriverContribution>();
	readonly navigation = new ContributionRegistry<NavigationContribution>();
}
