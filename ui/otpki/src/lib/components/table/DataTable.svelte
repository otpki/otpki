<script lang="ts" generics="TData extends RowData">
	import type { ConnectError } from '@connectrpc/connect';
	import {
		ChevronDownIcon,
		ChevronLeftIcon,
		ChevronRightIcon,
		ChevronsLeftIcon,
		ChevronsRightIcon,
		CircleAlertIcon,
		Ellipsis,
		InboxIcon,
		ListChecks,
		ListFilter
	} from '@lucide/svelte';
	import {
		buildHeaderGroups,
		type ColumnDef,
		type ColumnFiltersState,
		type ColumnVisibilityState,
		type Header,
		type PaginationState,
		type RowData,
		type RowSelectionState,
		type SortingState
	} from '@tanstack/table-core';
	import { type Component, createRawSnippet, type Snippet } from 'svelte';

	import { Button } from '#lib/components/shadcn/ui/button';
	import {
		createDataTable,
		type DataTableFeatures,
		FlexRender,
		renderComponent,
		renderSnippet
	} from '#lib/components/shadcn/ui/data-table';
	import * as DropdownMenu from '#lib/components/shadcn/ui/dropdown-menu';
	import * as Table from '#lib/components/shadcn/ui/table';
	import {
		type ColumnConfig,
		COMPOUND_ROW_KEY,
		type CompoundCellConfig,
		type RowDecorator,
		type TableView
	} from '#lib/types/components/table.svelte';
	import { resolveRowDecoration } from '#lib/utils/row-decorations';
	import { cn } from '#lib/utils/shadcn';
	import type {
		Filter,
		FilterGroup,
		PaginationInfoEntry
	} from '#proto/otpki/pgprotopaginate/v1/query_pb';

	import ErrorDisplay from '../errors/ErrorDisplay.svelte';
	import type { ActionItem } from './ActionsMenu.svelte';
	import ColumnVisibility from './ColumnVisibility.svelte';
	import CompoundHeader from './CompoundHeader.svelte';
	import FilterBuilder from './FilterBuilder.svelte';
	import SkeletonPlaceholder from './SkeletonPlaceholder.svelte';
	import SortableHeader from './SortableHeader.svelte';

	let {
		data = [],
		columns = [],
		showPagination = true,
		showFiltering = true,
		showColumnVisibility = true,
		showRowSelection = false,
		pageSize = 10,
		actions = null,
		showActionsColumn = (_data: TData[]) => true,
		checkbox = null,
		headerActions = undefined,
		headerActionsArg = {
			filters: [],
			filterGroups: [],
			totalCount: 0
		} as TableView,
		totalCount = 0,
		currentPage = 0,
		onPageChange = (_page: number) => {},
		onPageSizeChange = (_size: number) => {},
		onSort = (_sorting: SortingState) => {},
		sortingState = [] as SortingState,
		isMultiSort = false,
		onRowClick = (_row: TData) => {},
		isLoading = false,
		error = null as ConnectError | null,
		emptyMessage = '',
		stickyFirstColumn = false,
		stickyLastColumn = false,
		isRowSelected = (_row: TData) => false,
		paginationInfoColumns = [] as PaginationInfoEntry[],
		filters = [] as Filter[],
		onFiltersChange = (_filters: Filter[]) => {},
		filterGroups = [] as FilterGroup[],
		onFilterGroupsChange = (_filterGroups: FilterGroup[]) => {},
		columnVisibility: externalColumnVisibility,
		onColumnVisibilityChange = (_visibility: ColumnVisibilityState) => {},
		compoundKeys,
		decorateRow = undefined,
		// Row selection
		selectable = false,
		selectMode = false,
		allMatching = false,
		selectedCount = 0,
		hasFilters = false,
		idKey = 'id',
		rowSelection = $bindable({} as RowSelectionState),
		selectionActions = [] as ActionItem[],
		onToggleSelectMode = (_on: boolean) => {},
		onClearSelection = () => {},
		onSelectAllMatching = () => {}
	}: {
		data: TData[];
		columns: ColumnConfig[];
		showPagination?: boolean;
		showFiltering?: boolean;
		showColumnVisibility?: boolean;
		showRowSelection?: boolean;
		pageSize?: number;
		actions?: Component<{ data: never }> | null;
		showActionsColumn?: (data: TData[]) => boolean;
		checkbox?: Component | null;
		headerActions?: Snippet<[TableView]>;
		headerActionsArg?: TableView;
		totalCount?: number;
		currentPage?: number;
		onPageChange?: (page: number) => void;
		onPageSizeChange?: (size: number) => void;
		onSort?: (sorting: SortingState) => void;
		sortingState?: SortingState;
		isMultiSort?: boolean;
		onRowClick?: (row: TData) => void;
		isLoading?: boolean;
		error?: ConnectError | null;
		emptyMessage?: string;
		stickyFirstColumn?: boolean;
		stickyLastColumn?: boolean;
		isRowSelected?: (row: TData) => boolean;
		paginationInfoColumns?: PaginationInfoEntry[];
		filters?: Filter[];
		onFiltersChange?: (filters: Filter[]) => void;
		filterGroups?: FilterGroup[];
		onFilterGroupsChange?: (filterGroups: FilterGroup[]) => void;
		columnVisibility?: ColumnVisibilityState;
		onColumnVisibilityChange?: (visibility: ColumnVisibilityState) => void;
		compoundKeys?: CompoundCellConfig;
		decorateRow?: RowDecorator<TData>;
		selectable?: boolean;
		selectMode?: boolean;
		allMatching?: boolean;
		selectedCount?: number;
		hasFilters?: boolean;
		idKey?: string;
		rowSelection?: RowSelectionState;
		selectionActions?: ActionItem[];
		onToggleSelectMode?: (on: boolean) => void;
		onClearSelection?: () => void;
		onSelectAllMatching?: () => void;
	} = $props();

	let pagination = $state<PaginationState>({
		pageIndex: currentPage,
		pageSize
	});
	let sorting = $state<SortingState>(sortingState);
	let columnFilters = $state<ColumnFiltersState>([]);

	// Init column vis if cached, else derive from column config obj
	function getDefaultColumnVisibility(): ColumnVisibilityState {
		return columns.reduce((acc, col) => {
			acc[col.key] = !col.startHidden;
			return acc;
		}, {} as ColumnVisibilityState);
	}

	let columnVisibility = $state<ColumnVisibilityState>(
		externalColumnVisibility && Object.keys(externalColumnVisibility).length > 0
			? externalColumnVisibility
			: getDefaultColumnVisibility()
	);

	// Sync with cache
	$effect(() => {
		if (
			externalColumnVisibility &&
			Object.keys(externalColumnVisibility).length > 0
		) {
			columnVisibility = externalColumnVisibility;
		}
	});

	// Compound col renders only when both source cols are visible
	const effColumnVisibility = $derived.by(() => {
		if (!compoundKeys) return columnVisibility;
		const idKey = compoundKeys.idKey ?? 'id';
		const nameKey = compoundKeys.nameKey;
		const idVisible = columnVisibility[idKey] !== false;
		const nameVisible = columnVisibility[nameKey] !== false;
		const compoundVisible = idVisible && nameVisible;
		return {
			...columnVisibility,
			[COMPOUND_ROW_KEY]: compoundVisible,
			[idKey]: idVisible && !compoundVisible,
			[nameKey]: nameVisible && !compoundVisible
		};
	});

	function toggleColumnVisibility(key: string, value: boolean) {
		columnVisibility = { ...columnVisibility, [key]: value };
		onColumnVisibilityChange(columnVisibility);
	}

	// Calculate pagination values
	const pageCount = $derived(Math.ceil(totalCount / pageSize));
	const canPreviousPage = $derived(currentPage > 0);
	const canNextPage = $derived(currentPage < pageCount - 1);

	function setOrder(a: ColumnConfig | undefined, b: ColumnConfig | undefined) {
		if (a?.position !== undefined && b?.position !== undefined) {
			return a.position - b.position;
		}
		if (a?.position !== undefined) return -1;
		if (b?.position !== undefined) return 1;
		return 0;
	}

	// Group under parent label by order specified in groups col options
	function groupColumnDefs(
		pairs: Array<{
			config: ColumnConfig;
			def: ColumnDef<DataTableFeatures, TData>;
		}>
	): ColumnDef<DataTableFeatures, TData>[] {
		const out: ColumnDef<DataTableFeatures, TData>[] = [];
		const grouped: Record<string, ColumnDef<DataTableFeatures, TData>[]> = {};
		for (const pair of pairs) {
			const label = pair.config.group;
			if (!label) {
				out.push(pair.def);
				continue;
			}
			const members = grouped[label];
			if (members) {
				members.push(pair.def);
				continue;
			}
			const first = [pair.def];
			grouped[label] = first;
			out.push({
				id: `group_${label}`,
				header: label,
				columns: first
			});
		}
		return out;
	}

	// Columns to TanStack Col
	const tableColumns = $derived.by(() => {
		const cols: ColumnDef<DataTableFeatures, TData>[] = [];

		// Add checkbox column if row selection is enabled
		if (showRowSelection && checkbox) {
			const selectAll = allMatching;
			cols.push({
				id: 'select',
				header: ({ table }) =>
					renderComponent(checkbox, {
						// "select all matching" supersedes per-row picks
						checked: selectAll || table.getIsAllPageRowsSelected(),
						indeterminate:
							!selectAll &&
							table.getIsSomePageRowsSelected() &&
							!table.getIsAllPageRowsSelected(),
						disabled: selectAll,
						onCheckedChange: (value: unknown) =>
							table.toggleAllPageRowsSelected(!!value),
						'aria-label': 'Select all'
					}),
				cell: ({ row }) =>
					renderComponent(checkbox, {
						checked: selectAll || row.getIsSelected(),
						disabled: selectAll,
						onCheckedChange: (value: unknown) => row.toggleSelected(!!value),
						'aria-label': 'Select row'
					}),
				enableSorting: false,
				enableHiding: false
			});
		}

		// Column position ordering by index
		const orderedColumns = [...columns].sort(setOrder);

		// Add data columns
		const dataPairs: Array<{
			config: ColumnConfig;
			def: ColumnDef<DataTableFeatures, TData>;
		}> = [];
		orderedColumns.forEach((col) => {
			const columnDef: ColumnDef<DataTableFeatures, TData> = {
				id: col.key,
				header: col.enableSorting
					? ({ column }) =>
							renderComponent(SortableHeader, {
								column,
								sorting,
								children: col.header,
								subHeader: col.subHeader
							})
					: col.subHeader
						? () =>
								renderComponent(CompoundHeader, {
									header: col.header,
									subHeader: col.subHeader
								})
						: col.header,
				enableSorting: col.enableSorting,
				enableHiding: col.key !== COMPOUND_ROW_KEY,
				accessorFn: col.accessorFn,
				accessorKey: col.accessorKey || col.key
			};

			// Handle cell rendering
			if (col.cell) {
				columnDef.cell = ({ row, getValue }) => {
					const value = getValue();
					const result = col.cell!(value, row.original);

					if (typeof result === 'string') {
						const alignClass =
							col.align === 'right'
								? 'text-right'
								: col.align === 'center'
									? 'text-center'
									: '';
						const snippet = createRawSnippet(() => ({
							render: () => `<div class="${alignClass}">${result}</div>`
						}));
						return renderSnippet(snippet, value);
					} else if (
						result &&
						typeof result === 'object' &&
						'component' in result
					) {
						return renderComponent(result.component, result.props);
					}
					return value;
				};
			} else if (col.align) {
				columnDef.cell = ({ getValue }) => {
					const value = getValue();
					const alignClass =
						col.align === 'right'
							? 'text-right'
							: col.align === 'center'
								? 'text-center'
								: '';
					const snippet = createRawSnippet(() => ({
						render: () => `<div class="${alignClass}">${value}</div>`
					}));
					return renderSnippet(snippet, value);
				};
			}

			dataPairs.push({ config: col, def: columnDef });
		});
		cols.push(...groupColumnDefs(dataPairs));

		// Add actions column if provided and filter passes
		if (actions && showActionsColumn(data)) {
			cols.push({
				id: 'actions',
				header: 'Actions',
				cell: ({ row }) =>
					renderComponent(actions, { data: row.original as never }),
				enableSorting: false,
				enableHiding: false
			});
		}

		return cols;
	});

	// Resolve to real header
	function resolveLeafHeader(
		header: Header<DataTableFeatures, TData, unknown>
	): Header<DataTableFeatures, TData, unknown> {
		let leaf = header;
		while (leaf.isPlaceholder && leaf.subHeaders.length === 1) {
			const next = leaf.subHeaders[0];
			if (!next) break;
			leaf = next;
		}
		return leaf;
	}

	// Group defs count their leaves for full width cells
	const leafColumnCount = $derived(
		tableColumns.reduce(
			(n, c) => n + ('columns' in c && c.columns ? c.columns.length : 1),
			0
		)
	);

	// Create table instance
	const table = createDataTable({
		get data() {
			return data;
		},
		get columns() {
			return tableColumns;
		},
		state: {
			get pagination() {
				return pagination;
			},
			get sorting() {
				return sorting;
			},
			get columnVisibility() {
				return effColumnVisibility;
			},
			get rowSelection() {
				return rowSelection;
			},
			get columnFilters() {
				return columnFilters;
			}
		},
		onPaginationChange: (updater) => {
			if (typeof updater === 'function') {
				pagination = updater(pagination);
			} else {
				pagination = updater;
			}
		},
		onSortingChange: (updater) => {
			if (typeof updater === 'function') {
				sorting = updater(sorting);
			} else {
				sorting = updater;
			}
			// Call parent sort handler w/ state for PaginationRequest.sort
			onSort(sorting);
		},
		onColumnFiltersChange: (updater) => {
			if (typeof updater === 'function') {
				columnFilters = updater(columnFilters);
			} else {
				columnFilters = updater;
			}
		},
		onColumnVisibilityChange: () => {},
		onRowSelectionChange: (updater) => {
			if (typeof updater === 'function') {
				rowSelection = updater(rowSelection);
			} else {
				rowSelection = updater;
			}
		},
		// Key selection by a stable entity id so picks survive server pagination
		getRowId: (row, index) =>
			String(
				(row as Record<string, unknown>)?.[idKey] ??
					(row as Record<string, unknown>)?.id ??
					index
			),
		manualPagination: true,
		manualSorting: true,
		manualFiltering: true,
		enableMultiSort: true,
		isMultiSortEvent: () => isMultiSort,
		get pageCount() {
			return pageCount;
		}
	});

	function getHeaderGroups(
		visibility: ColumnVisibilityState,
		_columns: ColumnDef<DataTableFeatures, TData>[]
	) {
		const visibleColumns = table
			.getAllLeafColumns()
			.filter((column) => visibility[column.id] !== false);
		return buildHeaderGroups(table.getAllColumns(), visibleColumns, table);
	}

	function getTableRows(
		_data: TData[],
		_columns: ColumnDef<DataTableFeatures, TData>[]
	) {
		return table.getRowModel().rows;
	}

	const headerGroups = $derived(
		getHeaderGroups(effColumnVisibility, tableColumns)
	);
	const tableRows = $derived(getTableRows(data, tableColumns));

	function visibleCells(
		row: (typeof tableRows)[number],
		visibility: ColumnVisibilityState,
		_columns: ColumnDef<DataTableFeatures, TData>[]
	) {
		return row
			.getAllCells()
			.filter((cell) => visibility[cell.column.id] !== false);
	}

	// Page size options
	const pageSizeOptions = [10, 20, 30, 50, 100];

	// On scrolling x-axis
	let tableContainer = $state<HTMLDivElement>();
	let isScrollingX = $state(false);
	let scrollTimeout: ReturnType<typeof setTimeout>;

	$effect(() => {
		const handleAnyScroll = (e: Event) => {
			const target = e.target as HTMLElement;
			if (target && target.scrollLeft !== undefined && target.scrollLeft > 0) {
				// Check if it's our table or a parent of our table
				if (
					tableContainer &&
					(target === tableContainer ||
						tableContainer.contains(target) ||
						target.contains(tableContainer))
				) {
					isScrollingX = true;
					clearTimeout(scrollTimeout);
					scrollTimeout = setTimeout(() => {
						isScrollingX = false;
					}, 300);
				}
			}
		};
		document.addEventListener('scroll', handleAnyScroll, true); // listen for scrolls
		return () => {
			document.removeEventListener('scroll', handleAnyScroll, true);
			clearTimeout(scrollTimeout);
		};
	});
</script>

{#snippet headerControls()}
	{#if selectable && !selectMode && data.length > 0}
		<Button
			variant="outline"
			size="icon"
			aria-label="Select rows"
			onclick={() => onToggleSelectMode(true)}
		>
			<ListChecks class="h-4 w-4" />
		</Button>
	{/if}
	{#if selectMode}
		<Button variant="outline" onclick={() => onToggleSelectMode(false)}>
			Done
		</Button>
	{/if}
	{#if headerActions}
		{@render headerActions(headerActionsArg)}
	{/if}
{/snippet}

{#snippet selectionBar()}
	<div
		class="flex min-h-12 items-center justify-between gap-2 rounded-md border bg-muted/40 px-4 py-2 text-sm"
	>
		<span class="font-medium">
			{#if allMatching}
				{hasFilters
					? `All ${totalCount} matching the filter selected`
					: `All ${totalCount} records selected`}
			{:else}
				{selectedCount}
				{selectedCount === 1 ? 'row' : 'rows'} selected
			{/if}
		</span>
		<div class="flex items-center gap-1">
			{#if !allMatching && totalCount > 0}
				<Button variant="ghost" size="sm" onclick={onSelectAllMatching}>
					Select All
				</Button>
			{/if}
			{#if allMatching || selectedCount > 0}
				<Button variant="ghost" size="sm" onclick={onClearSelection}>
					Clear
				</Button>
				{#if selectionActions.length > 0}
					<DropdownMenu.Root>
						<DropdownMenu.Trigger>
							{#snippet child({ props })}
								<Button
									{...props}
									variant="ghost"
									size="icon"
									class="size-8"
									aria-label="Selection actions"
								>
									<Ellipsis class="size-4" />
								</Button>
							{/snippet}
						</DropdownMenu.Trigger>
						<DropdownMenu.Content align="end">
							{#each selectionActions as item (item.label)}
								<DropdownMenu.Item onclick={item.onclick}>
									{item.label}
								</DropdownMenu.Item>
							{/each}
						</DropdownMenu.Content>
					</DropdownMenu.Root>
				{/if}
			{/if}
		</div>
	</div>
{/snippet}

<div class="w-full space-y-4">
	<!-- Filter Builder -->
	{#if showFiltering && paginationInfoColumns.length > 0}
		<FilterBuilder
			{columns}
			{paginationInfoColumns}
			{filters}
			{filterGroups}
			{onFiltersChange}
			{onFilterGroupsChange}
		>
			{#snippet addButtonArea(addFilter, addFilterGroup, canAdd)}
				<div class="flex items-center justify-between">
					{#if canAdd}
						<div class="flex gap-2">
							<Button variant="outline" size="sm" onclick={addFilter}>
								<ListFilter class="mr-2 h-4 w-4" />
								Add Filter
							</Button>
							<Button variant="outline" size="sm" onclick={addFilterGroup}>
								<ListFilter class="mr-2 h-4 w-4" />
								Add Filter Group
							</Button>
						</div>
					{:else}
						<div></div>
					{/if}
					<div class="flex items-center gap-2">
						{@render headerControls()}
					</div>
				</div>
			{/snippet}
		</FilterBuilder>
	{:else if headerActions || selectable}
		<div class="flex items-center justify-end gap-2">
			{@render headerControls()}
		</div>
	{/if}

	{#if selectMode}
		{@render selectionBar()}
	{/if}

	{#if isLoading}
		<SkeletonPlaceholder text="Loading..." />
	{:else if error || data.length === 0}
		<div class="rounded-md border bg-background">
			<Table.Root>
				<Table.Body>
					<Table.Row class="hover:bg-transparent">
						<Table.Cell colspan={leafColumnCount} class="h-64 text-center">
							{#if error?.message}
								<div class="flex flex-col items-center justify-center py-12">
									<div class="mb-4 rounded-full bg-destructive/10 p-4">
										<CircleAlertIcon class="h-8 w-8 text-destructive" />
									</div>
									<h3 class="mb-2 text-lg font-semibold">Error Loading Data</h3>
									<ErrorDisplay {error} />
								</div>
							{:else}
								<div class="flex flex-col items-center justify-center py-12">
									<div class="mb-4 rounded-full bg-muted/50 p-4">
										<InboxIcon class="h-8 w-8 text-muted-foreground" />
									</div>
									<h3 class="mb-2 text-lg font-semibold">No Data Available</h3>
									{#if emptyMessage.length > 0}
										<p class="max-w-md text-sm text-muted-foreground">
											{emptyMessage}
										</p>
									{/if}
								</div>
							{/if}
						</Table.Cell>
					</Table.Row>
				</Table.Body>
			</Table.Root>
		</div>
	{:else}
		<div>
			<div
				class={cn(
					'relative overflow-x-auto border bg-background',
					showColumnVisibility || showPagination
						? 'rounded-t-md border-b-0'
						: 'rounded-md'
				)}
				bind:this={tableContainer}
			>
				<Table.Root>
					<Table.Header>
						{#each headerGroups as headerGroup, headerRowIndex (headerGroup.id)}
							{@const headerRowCount = headerGroups.length}
							{@const isLeafRow = headerRowIndex === headerRowCount - 1}
							<Table.Row
								class={cn('hover:bg-transparent', !isLeafRow && 'border-b-0!')}
							>
								{#each headerGroup.headers as header, index (header.id)}
									{@const isFirstCol = index === 0}
									{@const isLastCol = index === headerGroup.headers.length - 1}
									{@const isSticky =
										(!isLeafRow || headerRowCount === 1) &&
										((stickyFirstColumn && isFirstCol) ||
											(stickyLastColumn && isLastCol))}
									{@const stickyClasses = cn(
										isSticky &&
											`sticky z-10 transition-opacity duration-200 ${isFirstCol ? 'left-0 text-left' : 'right-0 text-center'}`,
										isSticky && isScrollingX && 'bg-background/90 opacity-75',
										isSticky && !isScrollingX && 'bg-background opacity-100'
									)}
									{#if !isLeafRow && header.isPlaceholder}
										{@const leaf = resolveLeafHeader(header)}
										<!-- no group -->
										<Table.Head
											rowspan={headerRowCount - headerRowIndex}
											class={cn(
												'h-12 px-4 text-left align-middle font-medium whitespace-nowrap text-muted-foreground has-[[role=checkbox]]:pr-0',
												leaf.column.getCanSort() &&
													'cursor-pointer select-none',
												stickyClasses
											)}
										>
											<FlexRender
												content={leaf.column.columnDef.header}
												context={leaf.getContext()}
											/>
										</Table.Head>
									{:else if !isLeafRow}
										<Table.Head
											colspan={header.colSpan}
											class={cn(
												'h-5 border-b px-2 text-center align-middle text-[11px] font-medium whitespace-nowrap text-muted-foreground',
												stickyClasses
											)}
										>
											<FlexRender
												content={header.column.columnDef.header}
												context={header.getContext()}
											/>
										</Table.Head>
									{:else if headerRowCount === 1 || header.column.parent}
										<!-- no group -->
										<Table.Head
											colspan={header.colSpan}
											class={cn(
												headerRowCount === 1
													? 'h-12 px-4 text-left align-middle font-medium whitespace-nowrap text-muted-foreground has-[[role=checkbox]]:pr-0'
													: 'h-7 px-2 text-left align-middle text-xs font-medium whitespace-nowrap text-muted-foreground',
												header.column.getCanSort() &&
													'cursor-pointer select-none',
												stickyClasses
											)}
										>
											{#if !header.isPlaceholder}
												<FlexRender
													content={header.column.columnDef.header}
													context={header.getContext()}
												/>
											{/if}
										</Table.Head>
									{/if}
								{/each}
							</Table.Row>
						{/each}
					</Table.Header>
					<Table.Body>
						{#each tableRows as row (row.id)}
							{@const isSelected =
								row.getIsSelected() || isRowSelected(row.original)}
							{@const decoration = resolveRowDecoration(
								decorateRow,
								row.original
							)}
							<Table.Row
								data-state={isSelected && 'selected'}
								class={cn(
									'h-14 cursor-pointer border-b transition-colors hover:bg-muted/50 data-[state=selected]:bg-muted',
									decoration?.rowClass
								)}
								style={decoration?.rowStyle}
								title={decoration?.title}
								onclick={() => {
									if (!selectMode) onRowClick(row.original);
								}}
							>
								{@const rowVisibleCells = visibleCells(
									row,
									effColumnVisibility,
									tableColumns
								)}
								{#each rowVisibleCells as cell, index (cell.id)}
									{@const isFirstCol = index === 0}
									{@const isLastCol = index === rowVisibleCells.length - 1}
									{@const isSticky =
										(stickyFirstColumn && isFirstCol) ||
										(stickyLastColumn && isLastCol)}
									<Table.Cell
										onclick={cell.column.id === 'actions'
											? (e: MouseEvent) => e.stopPropagation()
											: undefined}
										class={cn(
											'h-14 p-4 align-middle has-[[role=checkbox]]:pr-0',
											isSticky &&
												`sticky z-10 text-left transition-opacity duration-200 ${isFirstCol ? 'left-0' : 'right-0'}`,
											// Selected rows: match the row highlight so it spans sticky columns too
											isSticky && isSelected && 'bg-muted',
											// Decorated rows carry their tint into sticky columns
											isSticky && !isSelected && decoration?.stickyCellClass,
											// Otherwise keep an opaque bg so scrolled content doesn't bleed through
											isSticky &&
												!isSelected &&
												!decoration?.stickyCellClass &&
												(isScrollingX ? 'bg-background/90' : 'bg-background'),
											isSticky &&
												!isSelected &&
												(isScrollingX ? 'opacity-75' : 'opacity-100'),
											isFirstCol && decoration?.accentCellClass
										)}
									>
										<FlexRender
											content={cell.column.columnDef.cell}
											context={cell.getContext()}
										/>
									</Table.Cell>
								{/each}
							</Table.Row>
						{:else}
							<Table.Row class="hover:bg-transparent">
								<Table.Cell colspan={leafColumnCount} class="h-64 text-center">
									<div class="flex flex-col items-center justify-center py-12">
										<div class="mb-4 rounded-full bg-muted/50 p-4">
											<InboxIcon class="h-8 w-8 text-muted-foreground" />
										</div>
										<h3 class="mb-2 text-lg font-semibold">
											No Data Available
										</h3>
										<p class="max-w-md text-sm text-muted-foreground">
											{emptyMessage.length > 0
												? emptyMessage
												: 'No results found.'}
										</p>
									</div>
								</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			</div>

			{#if showColumnVisibility || showPagination}
				<div
					class="flex items-center justify-between rounded-b-md border bg-background px-4 py-2"
				>
					<div class="flex items-center divide-x">
						{#if showColumnVisibility}
							<div class={cn(showPagination && 'pr-4')}>
								<ColumnVisibility
									columnConfigs={columns}
									{columnVisibility}
									onToggleVisibility={toggleColumnVisibility}
								/>
							</div>
						{/if}
						{#if showPagination}
							<div
								class={cn(
									'flex items-center space-x-2',
									showColumnVisibility && 'pl-4'
								)}
							>
								<p class="text-sm font-medium">Rows per page</p>
								<DropdownMenu.Root>
									<DropdownMenu.Trigger>
										{#snippet child({ props })}
											<Button
												{...props}
												variant="outline"
												size="sm"
												class="w-17.5"
											>
												{pageSize}
												<ChevronDownIcon class="ml-2 h-4 w-4" />
											</Button>
										{/snippet}
									</DropdownMenu.Trigger>
									<DropdownMenu.Content align="start">
										{#each pageSizeOptions as size (size)}
											<DropdownMenu.Item
												onclick={() => {
													onPageSizeChange(size);
													table.setPageSize(size);
												}}
											>
												{size}
											</DropdownMenu.Item>
										{/each}
									</DropdownMenu.Content>
								</DropdownMenu.Root>
							</div>
						{/if}
					</div>

					{#if showPagination}
						<div class="flex items-center space-x-6">
							<div
								class="flex w-25 items-center justify-center text-sm font-medium"
							>
								Page {Math.max(0, currentPage) + 1} of {pageCount || 1}
							</div>
							<div class="flex items-center space-x-2">
								<Button
									variant="outline"
									class="hidden h-8 w-8 p-0 lg:flex"
									onclick={() => {
										onPageChange(0);
										table.setPageIndex(0);
									}}
									disabled={!canPreviousPage}
								>
									<span class="sr-only">Go to first page</span>
									<ChevronsLeftIcon class="h-4 w-4" />
								</Button>
								<Button
									variant="outline"
									class="h-8 w-8 p-0"
									onclick={() => {
										const newPage = Math.max(0, currentPage - 1);
										onPageChange(newPage);
										table.setPageIndex(newPage);
									}}
									disabled={!canPreviousPage}
								>
									<span class="sr-only">Go to previous page</span>
									<ChevronLeftIcon class="h-4 w-4" />
								</Button>
								<Button
									variant="outline"
									class="h-8 w-8 p-0"
									onclick={() => {
										const newPage = Math.max(
											0,
											Math.min(pageCount - 1, currentPage + 1)
										);
										onPageChange(newPage);
										table.setPageIndex(newPage);
									}}
									disabled={!canNextPage}
								>
									<span class="sr-only">Go to next page</span>
									<ChevronRightIcon class="h-4 w-4" />
								</Button>
								<Button
									variant="outline"
									class="hidden h-8 w-8 p-0 lg:flex"
									onclick={() => {
										const lastPage = Math.max(0, pageCount - 1);
										onPageChange(lastPage);
										table.setPageIndex(lastPage);
									}}
									disabled={!canNextPage}
								>
									<span class="sr-only">Go to last page</span>
									<ChevronsRightIcon class="h-4 w-4" />
								</Button>
							</div>
						</div>
					{/if}
				</div>
			{/if}
		</div>
	{/if}
</div>
