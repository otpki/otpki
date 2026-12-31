<script lang="ts">
	import { MoreHorizontal } from '@lucide/svelte';

	import { Badge } from '#lib/components/shadcn/ui/badge';
	import * as Tooltip from '#lib/components/shadcn/ui/tooltip';

	interface Props {
		items: unknown[];
		maxDisplay?: number;
		formatter?: (item: unknown) => string;
		tooltip?: (item: unknown) => string | null;
	}

	let {
		items = [],
		maxDisplay = 2,
		formatter = (item) => String(item),
		tooltip
	}: Props = $props();

	const displayItems = $derived(items.slice(0, maxDisplay));
	const remainingCount = $derived(Math.max(0, items.length - maxDisplay));
	const hasMore = $derived(remainingCount > 0);
</script>

{#if items.length === 0}
	<span class="text-muted-foreground">-</span>
{:else}
	<div class="flex max-w-full flex-wrap items-center gap-1">
		<!-- eslint-disable-next-line svelte/require-each-key -->
		{#each displayItems as item}
			{@const tooltipText = tooltip?.(item)}
			{#if tooltipText}
				<Tooltip.Provider>
					<Tooltip.Root>
						<Tooltip.Trigger>
							<Badge
								variant="secondary"
								class="px-1.5 py-0.5 text-xs font-normal"
							>
								{formatter(item)}
							</Badge>
						</Tooltip.Trigger>
						<Tooltip.Content class="max-h-96 max-w-lg overflow-auto">
							<pre class="text-xs">{tooltipText}</pre>
						</Tooltip.Content>
					</Tooltip.Root>
				</Tooltip.Provider>
			{:else}
				<Badge variant="secondary" class="px-1.5 py-0.5 text-xs font-normal">
					{formatter(item)}
				</Badge>
			{/if}
		{/each}

		{#if hasMore}
			<Tooltip.Provider>
				<Tooltip.Root>
					<Tooltip.Trigger>
						<Badge
							variant="outline"
							class="gap-0.5 px-1.5 py-0.5 text-xs font-normal"
						>
							<MoreHorizontal class="h-3 w-3" />
							{remainingCount}
						</Badge>
					</Tooltip.Trigger>
					<Tooltip.Content class="max-w-xs">
						<div class="flex flex-col gap-1">
							<!-- eslint-disable-next-line svelte/require-each-key -->
							{#each items.slice(maxDisplay) as item}
								<span class="text-xs">{formatter(item)}</span>
							{/each}
						</div>
					</Tooltip.Content>
				</Tooltip.Root>
			</Tooltip.Provider>
		{/if}
	</div>
{/if}
