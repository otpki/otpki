<script
	lang="ts"
	generics="I extends DescMessage, O extends DescMessage, TRow extends RowData = Record<string, unknown>"
>
	import type {
		DescMessage,
		DescMethodUnary,
		MessageInitShape
	} from '@bufbuild/protobuf';
	import { create } from '@bufbuild/protobuf';
	import type {
		ColumnVisibilityState,
		RowData,
		RowSelectionState,
		SortingState
	} from '@tanstack/table-core';
	import { type Component, onMount, type Snippet } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';

	import { Checkbox } from '#lib/components/shadcn/ui/checkbox';
	import ForeignKeyCell from '#lib/components/table/ForeignKeyCell.svelte';
	import {
		createQueries,
		createQuery,
		getTotalCount,
		inFilter,
		noValueOperators,
		paginationInfoRequest,
		paginationRequest,
		sort
	} from '#lib/pki-query';
	import {
		createTableStateManager,
		type TableStateManager
	} from '#lib/stores/table-state.svelte';
	import type {
		ColumnConfig,
		ColumnOptions,
		QuerySelection,
		RowDecorator,
		TableView
	} from '#lib/types/components/table.svelte';
	import { toForeignKeyValues } from '#lib/utils/export-data';
	import { generateColumnsFromSchema } from '#lib/utils/protobuf-columns';
	import {
		type Filter,
		type FilterGroup,
		type PaginationResponse
	} from '#proto/otpki/pgprotopaginate/v1/query_pb';

	import type { ActionItem } from './ActionsMenu.svelte';
	import DataTable from './DataTable.svelte';

	interface Props {
		method: DescMethodUnary<I, O>;
		requestSchema: I;
		listItemSchema?: DescMessage;
		columns?: ColumnConfig[];
		columnOptions?: ColumnOptions;
		pageSize?: number;
		defaultSortColumn?: string;
		defaultSortOrder?: 'asc' | 'desc';
		headerActions?: Snippet<[TableView]>;
		actions?: Component<{ data: never }> | null;
		showActionsColumn?: (data: TRow[]) => boolean;
		onRowClick?: (row: TRow) => void;
		onDataLoad?: (
			data: TRow[],
			pagination: { totalCount: number } | null
		) => void;
		stickyFirstColumn?: boolean;
		stickyLastColumn?: boolean;
		tableId?: string;
		baseFilters?: Filter[];
		selectable?: boolean;
		selectionActions?: ActionItem[];
		decorateRow?: RowDecorator<TRow>;
	}

	let {
		method,
		requestSchema,
		listItemSchema,
		columns: customColumns,
		columnOptions = {},
		pageSize = 10,
		defaultSortColumn,
		defaultSortOrder = 'asc',
		headerActions,
		actions,
		showActionsColumn,
		onRowClick,
		onDataLoad,
		stickyFirstColumn = true,
		stickyLastColumn = true,
		tableId,
		baseFilters = [],
		selectable = false,
		selectionActions = [],
		decorateRow
	}: Props = $props();

	// Structural slice of generated list responses
	type ListShape = { data?: TRow[]; pagination?: PaginationResponse };

	let stateManager: TableStateManager | undefined = $state(undefined);
	onMount(() => {
		// Setup cache and apply cached table state if tableId is in store
		if (tableId) {
			stateManager = createTableStateManager(tableId, {
				filters: [],
				filterGroups: [],
				columnVisibility: {},
				pageSize,
				currentPage: 0
			});

			if (stateManager.filters.length > 0) {
				filters = stateManager.filters;
			}
			if (stateManager.filterGroups.length > 0) {
				filterGroups = stateManager.filterGroups;
			}
			if (Object.keys(stateManager.columnVisibility).length > 0) {
				columnVisibility = stateManager.columnVisibility;
			}
			currentPageSize = stateManager.pageSize;
			skip = BigInt(stateManager.currentPage * stateManager.pageSize);
		}
	});

	let currentPageSize = $state(pageSize);
	let skip = $state(BigInt(0));

	function getValueAtPath(row: Record<string, unknown>, path: string): unknown {
		return path.split('.').reduce<unknown>((current, part) => {
			if (!current || typeof current !== 'object') return undefined;
			return (current as Record<string, unknown>)[part];
		}, row);
	}

	function getLookupValue(
		row: Record<string, unknown>,
		columnKey: string
	): unknown {
		const customColumn = customColumns?.find((col) => col.key === columnKey);
		if (customColumn?.accessorFn) {
			return customColumn.accessorFn(row);
		}
		const accessorKey = customColumn?.accessorKey || columnKey;
		return getValueAtPath(row, accessorKey);
	}

	function canSortCol(columnKey: string): boolean {
		if (customColumns) {
			return customColumns.some((c) => c.key === columnKey);
		}
		return (
			listItemSchema?.fields.some(
				(f) => (f.jsonName || f.localName || f.name) === columnKey
			) ?? false
		);
	}

	let sorting = $state<SortingState>(
		defaultSortColumn && canSortCol(defaultSortColumn)
			? [{ id: defaultSortColumn, desc: defaultSortOrder === 'desc' }]
			: []
	);
	let isMultiSort = $state(false);
	let filters = $state<Filter[]>([]);
	let filterGroups = $state<FilterGroup[]>([]);
	let columnVisibility = $state<ColumnVisibilityState>({});

	const columnsInfoQuery = $derived(
		createQuery(
			method,
			create(requestSchema, {
				pagination: paginationInfoRequest()
			} as unknown as MessageInitShape<I>)
		)
	);

	// Get column info from API response
	const paginationInfoColumns = $derived(
		(columnsInfoQuery.data as ListShape | undefined)?.pagination?.paginationInfo
			?.columns ?? []
	);

	// Derive sortable columns from API response
	const sortableColumns = $derived(
		new SvelteSet<string>(
			paginationInfoColumns.filter((c) => c.sortable).map((c) => c.column)
		)
	);

	const baseColumns = $derived.by(() => {
		if (customColumns) return customColumns;
		if (!listItemSchema) return [];

		return generateColumnsFromSchema(listItemSchema, columnOptions).map(
			(col) => ({
				...col,
				enableSorting: sortableColumns.has(col.sortKey || '')
			})
		);
	});

	// Handle filter changes from FilterBuilder
	function handleFiltersChange(newFilters: Filter[]) {
		filters = newFilters;
		skip = BigInt(0); // Reset to first page when filters change
		stateManager?.setFilters(newFilters);
	}

	// Handle filter group changes from FilterBuilder
	function handleFilterGroupsChange(newFilterGroups: FilterGroup[]) {
		filterGroups = newFilterGroups;
		skip = BigInt(0); // Reset to first page when filter groups change
		stateManager?.setFilterGroups(newFilterGroups);
	}

	// Handle page change
	function handlePageChange(page: number) {
		const safePage = Math.max(0, page);
		skip = BigInt(safePage * currentPageSize);
		stateManager?.setCurrentPage(safePage);
	}

	// Handle page size change
	function handlePageSizeChange(size: number) {
		currentPageSize = size;
		skip = BigInt(0);
		stateManager?.setPageSize(size);
	}

	// Handle column vis change
	function handleColumnVisibilityChange(visibility: ColumnVisibilityState) {
		columnVisibility = visibility;
		stateManager?.setColumnVisibility(visibility);
	}

	// Reset page to 1 on conflict with cached state vs current data
	$effect(() => {
		if (stateManager && totalCount > 0) {
			const wasAdjusted = stateManager.validateCurrentPage(totalCount);
			if (wasAdjusted) {
				skip = BigInt(stateManager.currentPage * currentPageSize);
			}
		}
	});

	// Build filters for query, user filters + base filters
	const activeFilters = $derived.by(() => {
		const userFilters = filters.filter((f) => {
			if (noValueOperators.has(f.operator)) {
				return true;
			}
			// Only include if values array has content
			return f.values && f.values.length > 0;
		});
		return [...baseFilters, ...userFilters];
	});

	const queryInput = $derived.by(() => {
		const sortItems = sorting.map((s) => {
			const column = baseColumns.find((col) => col.key === s.id);
			// Sort state ids are jsonNames; the wire format needs the proto field
			// name. Resolve through the schema so hidden/excluded columns still map.
			const field = listItemSchema?.fields.find(
				(f) => (f.jsonName || f.localName || f.name) === s.id
			);
			return sort(
				column?.sortKey || field?.name || s.id,
				s.desc ? 'desc' : 'asc'
			);
		});

		return create(requestSchema, {
			pagination: paginationRequest({
				pageSize: BigInt(currentPageSize),
				skip,
				sort: sortItems,
				filters: activeFilters,
				filterGroups
			})
		} as unknown as MessageInitShape<I>);
	});

	const query = createQuery(method, () => queryInput);

	// Extract data from response
	const tableData = $derived((query.data as ListShape | undefined)?.data ?? []);

	const totalCount = $derived(
		getTotalCount(query.data as ListShape | undefined)
	);

	// Row selection
	let selectMode = $state(false);
	let rowSelection = $state<RowSelectionState>({});
	let allMatching = $state(false);

	const idKey = $derived(columnOptions.compoundKeys?.idKey ?? 'id');
	const selectedIds = $derived(
		Object.keys(rowSelection).filter((k) => rowSelection[k])
	);
	const selectedCount = $derived(selectedIds.length);
	const hasFilters = $derived(
		activeFilters.length > 0 || filterGroups.length > 0
	);

	const selection = $derived.by<QuerySelection | undefined>(() => {
		if (!selectMode) return undefined;
		if (allMatching) {
			return {
				filters: activeFilters,
				filterGroups,
				label: hasFilters
					? `all ${totalCount} matching filter`
					: `all ${totalCount} records`,
				count: totalCount
			};
		}
		if (selectedIds.length > 0) {
			return {
				filters: [inFilter(idKey, selectedIds)],
				filterGroups: [],
				label: `${selectedIds.length} selected`,
				count: selectedIds.length
			};
		}
		return undefined;
	});

	const view = $derived<TableView>({
		listItemSchema,
		foreignKeys: columnOptions.foreignKeys,
		filters: activeFilters,
		filterGroups,
		selection,
		totalCount
	});

	function toggleSelectMode(on: boolean) {
		selectMode = on;
		if (!on) {
			rowSelection = {};
			allMatching = false;
		}
	}

	function clearSelection() {
		rowSelection = {};
		allMatching = false;
	}

	function selectAllMatching() {
		allMatching = true;
		rowSelection = {}; // all-matching supersedes per-row picks
	}

	const foreignKeyLookups = $derived.by(() => {
		if (!columnOptions.foreignKeys || tableData.length === 0) return [];
		return Object.entries(columnOptions.foreignKeys)
			.map(([columnKey, mapping]) => {
				if (!mapping.method || !mapping.requestSchema) return null;
				const searchField = mapping.searchField || mapping.field || 'id';
				const values = [
					...new Set(
						tableData.flatMap((row) =>
							toForeignKeyValues(
								getLookupValue(row as Record<string, unknown>, columnKey),
								mapping
							).map(String)
						)
					)
				];
				if (values.length === 0) return null;
				return {
					columnKey,
					mapping,
					searchField,
					values
				};
			})
			.filter(
				(lookup): lookup is NonNullable<typeof lookup> => lookup !== null
			);
	});

	const foreignKeyQueries = createQueries(
		() =>
			foreignKeyLookups.map((lookup) => ({
				schema: lookup.mapping.method!,
				input: create(lookup.mapping.requestSchema!, {
					pagination: paginationRequest({
						pageSize: BigInt(lookup.values.length),
						filters: [inFilter(lookup.searchField, lookup.values)]
					})
				})
			})),
		{}
	);

	const foreignKeyDisplayValues = $derived.by(() => {
		const displayValues: Record<string, Record<string, string>> = {};
		for (const [index, lookup] of foreignKeyLookups.entries()) {
			const items =
				((foreignKeyQueries?.[index]?.data as { data?: unknown[] } | undefined)
					?.data as Record<string, unknown>[] | undefined) || [];
			const lookupValues: Record<string, string> = {};
			for (const item of items) {
				const key = item[lookup.searchField];
				if (key === null || key === undefined) continue;
				const value =
					lookup.mapping.getDisplayValue?.(item) ??
					item[lookup.mapping.displayField || lookup.searchField] ??
					key;
				lookupValues[String(key)] = String(value);
			}
			displayValues[lookup.columnKey] = lookupValues;
		}
		return displayValues;
	});

	const columns = $derived.by(() => {
		const foreignKeys = Object.fromEntries(
			Object.entries(columnOptions.foreignKeys || {}).map(([key, mapping]) => [
				key,
				{
					...mapping,
					displayValues: foreignKeyDisplayValues[key]
				}
			])
		);

		if (customColumns) {
			return customColumns.map((col) => {
				const mapping = foreignKeys[col.key];
				if (!mapping) return col;
				return {
					...col,
					cell: (value: unknown) => ({
						component: ForeignKeyCell as unknown as Component<
							Record<string, unknown>
						>,
						props: { value, mapping }
					})
				};
			});
		}
		if (!listItemSchema) return [];
		return generateColumnsFromSchema(listItemSchema, {
			...columnOptions,
			foreignKeys
		}).map((col) => ({
			...col,
			enableSorting: sortableColumns.has(col.sortKey || '')
		}));
	});

	// Call onDataLoad when data changes
	onMount(() => {
		if (onDataLoad && tableData.length > 0) {
			onDataLoad(tableData, { totalCount });
		}
	});
</script>

<div class="h-full overflow-auto">
	<div
		class="container mt-6 flex w-full max-w-full flex-col justify-self-center px-6 pb-4"
	>
		<DataTable
			data={tableData}
			{columns}
			showPagination={true}
			showFiltering={true}
			showColumnVisibility={true}
			pageSize={currentPageSize}
			{totalCount}
			currentPage={Number(skip / BigInt(currentPageSize))}
			{headerActions}
			headerActionsArg={view}
			{selectable}
			{selectMode}
			{allMatching}
			{selectedCount}
			{hasFilters}
			{idKey}
			showRowSelection={selectMode}
			checkbox={Checkbox}
			bind:rowSelection
			{selectionActions}
			onToggleSelectMode={toggleSelectMode}
			onClearSelection={clearSelection}
			onSelectAllMatching={selectAllMatching}
			{actions}
			{showActionsColumn}
			onPageChange={handlePageChange}
			onPageSizeChange={handlePageSizeChange}
			onSort={(newSorting) => {
				sorting = newSorting;
				isMultiSort = true; // Turning on multisort after first sort is applied, so default sort is cleared
			}}
			sortingState={sorting}
			{isMultiSort}
			{onRowClick}
			isLoading={query.isLoading}
			error={query.error}
			{stickyFirstColumn}
			{stickyLastColumn}
			{paginationInfoColumns}
			{filters}
			{filterGroups}
			onFiltersChange={handleFiltersChange}
			onFilterGroupsChange={handleFilterGroupsChange}
			{columnVisibility}
			onColumnVisibilityChange={handleColumnVisibilityChange}
			compoundKeys={columnOptions.compoundKeys}
			{decorateRow}
		/>
	</div>
</div>
