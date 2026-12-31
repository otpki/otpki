<script lang="ts" generics="TData extends RowData">
	import { ArrowDownIcon, ArrowUpDownIcon, ArrowUpIcon } from '@lucide/svelte';
	import type { Column, RowData, SortingState } from '@tanstack/table-core';

	import type { DataTableFeatures } from '#lib/components/shadcn/ui/data-table/data-table.svelte';

	let {
		column,
		sorting,
		children,
		subHeader
	}: {
		column: Pick<
			Column<DataTableFeatures, TData>,
			'getIsSorted' | 'getSortIndex' | 'getToggleSortingHandler'
		>;
		sorting: SortingState;
		children: string;
		subHeader?: string;
	} = $props();

	const isSorted = $derived(column.getIsSorted());
	const sortIndex = $derived(column.getSortIndex());
	const sortedCount = $derived(sorting.length);
</script>

<button
	class="flex items-center gap-1 font-medium transition-colors hover:text-foreground"
	onclick={column.getToggleSortingHandler()}
>
	<span>{children}</span>
	{#if subHeader}
		<span
			class="font-mono text-[11px] font-normal tracking-tight text-muted-foreground/60"
		>
			/ {subHeader}
		</span>
	{/if}
	{#if isSorted === 'asc'}
		<ArrowUpIcon class="h-4 w-4" />
	{:else if isSorted === 'desc'}
		<ArrowDownIcon class="h-4 w-4" />
	{:else}
		<ArrowUpDownIcon class="h-4 w-4 opacity-50" />
	{/if}
	{#if isSorted && sortedCount > 1}
		<span class="text-xs text-muted-foreground">{sortIndex + 1}</span>
	{/if}
</button>
