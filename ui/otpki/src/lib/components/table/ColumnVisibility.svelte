<script lang="ts">
	import { ChevronDownIcon } from '@lucide/svelte';
	import type { ColumnVisibilityState } from '@tanstack/table-core';

	import { Button } from '#lib/components/shadcn/ui/button';
	import * as DropdownMenu from '#lib/components/shadcn/ui/dropdown-menu';
	import {
		type ColumnConfig,
		COMPOUND_ROW_KEY
	} from '#lib/types/components/table.svelte';

	interface Props {
		columnConfigs: ColumnConfig[];
		columnVisibility: ColumnVisibilityState;
		onToggleVisibility: (key: string, value: boolean) => void;
	}

	let { columnConfigs, columnVisibility, onToggleVisibility }: Props = $props();

	function setOrder(a: ColumnConfig | undefined, b: ColumnConfig | undefined) {
		if (a?.position !== undefined && b?.position !== undefined) {
			return a.position - b.position;
		}
		if (a?.position !== undefined) return -1;
		if (b?.position !== undefined) return 1;
		return 0;
	}

	function isVisible(col: ColumnConfig): boolean {
		return col.key in columnVisibility
			? columnVisibility[col.key] !== false
			: !col.startHidden;
	}

	const hideableColumns = $derived(
		columnConfigs
			.filter((c) => c.key !== COMPOUND_ROW_KEY)
			.sort((a, b) => setOrder(a, b))
	);
</script>

<div class="flex items-center space-x-2">
	<p class="text-sm font-medium">Visible columns</p>
	<DropdownMenu.Root>
		<DropdownMenu.Trigger>
			{#snippet child({ props })}
				<Button {...props} variant="outline" size="sm">
					{hideableColumns.filter(isVisible).length} of {hideableColumns.length}
					<ChevronDownIcon class="ml-2 h-4 w-4" />
				</Button>
			{/snippet}
		</DropdownMenu.Trigger>
		<DropdownMenu.Content align="start" class="max-h-90 w-56 overflow-y-auto">
			<DropdownMenu.Label
				class="sticky pb-1 text-xs font-normal text-muted-foreground"
			>
				Show/hide columns
			</DropdownMenu.Label>
			{#each hideableColumns as col (col.key)}
				<DropdownMenu.CheckboxItem
					class="capitalize"
					checked={isVisible(col)}
					onCheckedChange={(value) => onToggleVisibility(col.key, !!value)}
					closeOnSelect={false}
				>
					{col.group
						? `${col.group}: ${col.header || col.key}`
						: col.header || col.key}
				</DropdownMenu.CheckboxItem>
			{/each}
		</DropdownMenu.Content>
	</DropdownMenu.Root>
</div>
