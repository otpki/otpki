<script lang="ts">
	import type { SvelteSet } from 'svelte/reactivity';

	import { Checkbox } from '#lib/components/shadcn/ui/checkbox';

	export interface ModelChecklistItem {
		key: string;
		label: string;
		count?: number;
		disabled?: boolean;
	}

	let {
		items,
		selected
	}: {
		items: ModelChecklistItem[];
		selected: SvelteSet<string>;
	} = $props();

	const uid = $props.id();

	function toggle(item: ModelChecklistItem, checked: boolean) {
		if (checked) {
			selected.add(item.key);
		} else {
			selected.delete(item.key);
		}
	}
</script>

<ul class="grid grid-cols-1 gap-x-4 sm:grid-cols-2">
	{#each items as item (item.key)}
		<li>
			<label
				for={`${uid}-${item.key}`}
				class="flex items-center gap-2 py-1 text-sm {item.disabled
					? 'cursor-not-allowed text-muted-foreground'
					: 'cursor-pointer'}"
			>
				<Checkbox
					id={`${uid}-${item.key}`}
					checked={selected.has(item.key)}
					onCheckedChange={(checked) => toggle(item, checked === true)}
					disabled={item.disabled}
				/>
				<span class="min-w-0 flex-1 truncate">{item.label}</span>
				{#if item.count !== undefined}
					<span class="text-muted-foreground tabular-nums">
						{item.count.toLocaleString()}
					</span>
				{/if}
			</label>
		</li>
	{/each}
</ul>
