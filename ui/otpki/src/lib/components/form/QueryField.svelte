<script lang="ts">
	import { create } from '@bufbuild/protobuf';
	import {
		CheckIcon,
		ChevronsUpDownIcon,
		PlusIcon,
		RefreshCwIcon,
		SearchIcon,
		XIcon
	} from '@lucide/svelte';
	import * as _ from 'lodash-es';
	import type { Component } from 'svelte';
	import { SvelteMap } from 'svelte/reactivity';

	import { buttonVariants } from '#lib/components/shadcn/ui/button';
	import { Button } from '#lib/components/shadcn/ui/button';
	import { Input } from '#lib/components/shadcn/ui/input';
	import * as Popover from '#lib/components/shadcn/ui/popover';
	import { Skeleton } from '#lib/components/shadcn/ui/skeleton';
	import * as Table from '#lib/components/shadcn/ui/table';
	import {
		createQuery,
		equalsFilter,
		getTotalCount,
		ilikeFilter,
		inFilter,
		orFilterGroup,
		paginationRequest,
		skipToken,
		sort
	} from '#lib/pki-query';
	import type { QueryFieldConfig } from '#lib/types/components/form.svelte';
	import { generateColumnsFromSchema } from '#lib/utils/protobuf-columns';
	import { cn } from '#lib/utils/shadcn';

	interface Props {
		value: unknown;
		config: QueryFieldConfig;
		placeholder?: string;
		disabled?: boolean;
		id?: string;
		class?: string;
		multiple?: boolean;
		filter?: {
			key: string;
			values: unknown[];
			action?: 'keep' | 'omit' | 'highlight' | 'disable' | 'custom';
			component?: Component;
		} | null;
		sortColumn?: string;
		sortOrder?: 'asc' | 'desc';
		loadingQuery?: { isLoading: boolean } | null; // Store from createQuery for background loading
		loadingMessage?: string;
		formData?: Record<string, unknown>; // Parent form data, used by buildRequest for context-dependent queries
	}

	let {
		value = $bindable(),
		config,
		placeholder = 'Select...',
		disabled = false,
		id,
		class: className = '',
		multiple = false,
		filter = null,
		sortColumn = 'created_at',
		sortOrder = 'desc',
		loadingQuery = null,
		loadingMessage = '',
		formData = {}
	}: Props = $props();

	let open = $state(false);
	let searchValue = $state('');
	let debouncedSearchValue = $state('');
	let pageSize = $state(config.pageSize || 10);
	let skip = $state(BigInt(0));
	let searchTimeout: ReturnType<typeof setTimeout>;
	let isSearching = $state(false);
	const selectedLabels = new SvelteMap<unknown, string>();
	const selectedLabel = $derived(
		multiple ? undefined : selectedLabels.get(value)
	);
	const selectedNames = $derived(
		multiple && Array.isArray(value)
			? value
					.map((id) => selectedLabels.get(id))
					.filter(Boolean)
					.join(', ')
			: ''
	);

	// Get nested field value using dot/bracket notation
	function getNestedValue(obj: unknown, path: string): unknown {
		return path.split('.').reduce((current: unknown, key) => {
			const match = key.match(/^(.+)\[(\d+)\]$/);
			if (match) {
				// For array [index] brackets
				const [, prop, index] = match;
				return (current as Record<string, unknown[]>)?.[prop]?.[
					parseInt(index)
				];
			}
			return (current as Record<string, unknown>)?.[key];
		}, obj);
	}

	// Build search filters
	function buildSearchFilters() {
		if (!debouncedSearchValue || !config.searchFields?.length) return null;

		const searchFilters = config.searchFields.flatMap((field) => {
			if (typeof field === 'object') {
				const names = Array.isArray(field?.names) ? field.names : [field.names];
				const transform =
					(field?.transform as (value: string) => unknown) || null;
				const newVal = transform
					? transform(debouncedSearchValue)
					: debouncedSearchValue;
				return names.map((name) => ilikeFilter(name, String(newVal)));
			}
			return [ilikeFilter(field, debouncedSearchValue)];
		});

		// Use OR filter group for search filters to match any search field
		if (searchFilters.length > 1) {
			return orFilterGroup(searchFilters);
		}
		return searchFilters[0];
	}

	// Client-side keep+omit filters load the resp data upfront
	const hasClientFilter = $derived(
		!!filter &&
			filter.values?.length > 0 &&
			['keep', 'omit'].includes(filter.action || 'keep')
	);

	function queryInput() {
		// Request everything unpaginated when requerying on empty cache
		const shouldRequestAll = hasClientFilter;

		const searchFilter = buildSearchFilters();
		const allFilters = [...(config.filters || [])];
		const filterGroups = [];

		// Add search filter as a filter group if it's a group, otherwise add to filters
		if (searchFilter) {
			if ('filters' in searchFilter) {
				filterGroups.push(searchFilter);
			} else {
				allFilters.push(searchFilter);
			}
		}

		const pagination = paginationRequest({
			pageSize: shouldRequestAll ? BigInt(1000) : BigInt(pageSize),
			skip: shouldRequestAll ? BigInt(0) : skip,
			sort: [sort(sortColumn, sortOrder)],
			filters: allFilters,
			filterGroups
		});

		if (config.buildRequest) {
			return config.buildRequest(pagination, allFilters, formData);
		}

		return create(config.requestSchema, { pagination });
	}

	// Keep the observer mounted while the picker changes its search or page.
	const query = createQuery(
		() => config.method,
		() => (open ? queryInput() : skipToken),
		() => config.queryOptions ?? {}
	);

	function labelResolutionInput() {
		let unresolved: unknown[];
		if (multiple) {
			if (!Array.isArray(value) || value.length === 0) return null;
			unresolved = value.filter((v) => !selectedLabels.has(v));
		} else {
			if (value === undefined || value === null || value === '') return null;
			if (selectedLabel) return null;
			unresolved = [value];
		}

		if (unresolved.length === 0) return null;

		const valueFilter =
			unresolved.length === 1
				? equalsFilter(
						config.valueField,
						unresolved[0] as string | number | bigint
					)
				: inFilter(
						config.valueField,
						unresolved as (string | number | bigint)[]
					);

		const allFilters = [...(config.filters || []), valueFilter];
		const pagination = paginationRequest({
			pageSize: BigInt(unresolved.length),
			skip: BigInt(0),
			filters: allFilters
		});

		if (config.buildRequest) {
			return config.buildRequest(pagination, allFilters, formData);
		}
		return create(config.requestSchema, { pagination });
	}

	const labelResolutionQuery = createQuery(
		() => config.method,
		() => labelResolutionInput() ?? skipToken,
		() => config.queryOptions ?? {}
	);

	// Pull ALL data from response and apply client-side filter if provided
	const allFilteredItems = $derived.by(() => {
		if (!query.data) return [];
		const extracted = config.extractData
			? config.extractData(query.data)
			: (query.data as { data?: unknown[] });
		let resultItems = extracted.data || [];

		// Apply client-side filter if provided
		if (filter && hasClientFilter) {
			const action = filter.action || 'keep';
			resultItems = resultItems.filter((item) => {
				const itemValue = getNestedValue(item, filter.key);
				return action === 'keep'
					? filter.values.includes(itemValue)
					: !filter.values.includes(itemValue);
			});
		}

		return resultItems;
	});

	const items = $derived.by(() => {
		if (hasClientFilter) {
			return allFilteredItems.slice(Number(skip), Number(skip) + pageSize);
		}
		return allFilteredItems;
	});

	// Get meta for mini table pagination
	const totalCount = $derived.by(() => {
		if (hasClientFilter) {
			return allFilteredItems.length;
		}
		if (!query.data) return 0;
		const extracted = config.extractData
			? config.extractData(query.data)
			: query.data;
		return getTotalCount(extracted as { pagination?: { totalCount?: bigint } });
	});

	// Generate columns
	const columns = $derived.by(() => {
		if (!config.listItemSchema) return [];
		// Generate basic columns from schema
		return generateColumnsFromSchema(config.listItemSchema, {
			include:
				config.displayFields ||
				[config.valueField, config.labelField || config.valueField].filter(
					Boolean
				),
			exclude: [],
			customRenderers: config.customRenderers
		});
	});

	// Get label for an item + convert enums to string
	function getItemLabel(item: unknown) {
		if (!config.labelField) {
			return String(getNestedValue(item, config.valueField));
		}

		const labelValue = getNestedValue(item, config.labelField);
		const field = config.listItemSchema.fields.find(
			(f) => (f.jsonName || f.name) === config.labelField
		);

		const fieldName = field?.jsonName || field?.localName || field?.name || '';
		if (config.customRenderers?.[fieldName]) {
			return String(config.customRenderers[fieldName](labelValue, item));
		}

		// Convert enum to string/display label
		if (field?.fieldKind === 'enum' && typeof labelValue === 'number') {
			const enumValue = field.enum.values.find((v) => v.number === labelValue);
			return enumValue?.name || String(labelValue);
		}

		return String(labelValue);
	}

	// Handle item selection
	function selectItem(item: unknown) {
		const itemValue = getNestedValue(item, config.valueField);
		const itemLabel = getItemLabel(item);

		if (multiple) {
			// Multiple selection mode
			if (!Array.isArray(value)) {
				value = [];
			}

			const currentValues = [...(value as unknown[])];
			const index = currentValues.findIndex((v) => v === itemValue);
			if (index >= 0) {
				// Remove if already selected
				currentValues.splice(index, 1);
				selectedLabels.delete(itemValue);
			} else {
				// Add if not selected
				currentValues.push(itemValue);
				selectedLabels.set(itemValue, itemLabel);
			}

			value = currentValues.length > 0 ? currentValues : undefined;
		} else {
			// Single selection mode
			if (value && itemValue && itemValue === value) {
				value = undefined;
			} else {
				value = itemValue;
				selectedLabels.set(itemValue, itemLabel);
			}
			open = false;
		}
	}

	// Clear all selections
	function clearSelection() {
		value = undefined;
		selectedLabels.clear();
	}

	// Handle search input with debounce 800ms for now
	function handleSearchInput(val: string) {
		searchValue = val;
		isSearching = true;
		clearTimeout(searchTimeout);
		searchTimeout = setTimeout(() => {
			debouncedSearchValue = val;
			skip = BigInt(0);
			isSearching = false;
		}, 400);
	}

	$effect(() => {
		return () => clearTimeout(searchTimeout);
	});

	// Reset pagination when filter changes
	$effect(() => {
		void filter?.values;
		skip = BigInt(0);
	});

	// Get display text from the targeted label query
	$effect(() => {
		if (!labelResolutionQuery.data) return;

		const extracted = config.extractData
			? config.extractData(labelResolutionQuery.data)
			: (labelResolutionQuery.data as { data?: unknown[] });
		const resolvedItems = extracted?.data || [];

		if (multiple && Array.isArray(value)) {
			for (const item of resolvedItems) {
				const itemValue = getNestedValue(item, config.valueField);
				if (value.includes(itemValue) && !selectedLabels.has(itemValue)) {
					selectedLabels.set(itemValue, getItemLabel(item));
				}
			}
		} else if (value && !selectedLabel) {
			const foundItem = resolvedItems.find(
				(item) => getNestedValue(item, config.valueField) === value
			);
			if (foundItem) {
				selectedLabels.set(value, getItemLabel(foundItem));
			}
		}
	});

	// Resolve labels from visible items - selection only pruned when filter excludes
	$effect(() => {
		if (!value) {
			selectedLabels.clear();
		} else if (multiple && Array.isArray(value)) {
			for (const val of value) {
				if (selectedLabels.has(val)) continue;
				const foundItem = items.find(
					(item) => getNestedValue(item, config.valueField) === val
				);
				if (foundItem) {
					selectedLabels.set(val, getItemLabel(foundItem));
				}
			}

			// Client-side filtering drops selections outside the filtered results.
			if (hasClientFilter && query.data) {
				const validValues = value.filter((val) =>
					allFilteredItems.some(
						(item) => getNestedValue(item, config.valueField) === val
					)
				);
				if (validValues.length !== value.length) {
					for (const val of value) {
						if (!validValues.includes(val)) {
							selectedLabels.delete(val);
						}
					}
					value = validValues.length > 0 ? validValues : undefined;
				}
			}
		} else if (items.length > 0) {
			const foundItem = items.find(
				(item) => getNestedValue(item, config.valueField) === value
			);
			if (foundItem) {
				selectedLabels.set(value, getItemLabel(foundItem));
			} else if (
				hasClientFilter &&
				query.data &&
				!allFilteredItems.some(
					(item) => getNestedValue(item, config.valueField) === value
				)
			) {
				// Clear value if it doesn't exist in filtered items
				value = undefined;
				selectedLabels.clear();
			}
		}
	});

	// Pagination derived from meta
	const hasMore = $derived(totalCount > Number(skip) + items.length);
	const hasPrevious = $derived(skip > BigInt(0));

	function refresh() {
		if (open) {
			void query.refetch();
		} else {
			open = true;
		}
	}
</script>

<div class="flex w-full items-center gap-2">
	<div class="min-w-0 flex-1">
		<Popover.Root bind:open>
			<Popover.Trigger
				{id}
				{disabled}
				class={buttonVariants({
					variant: 'outline',
					class: cn(
						'w-full justify-between',
						disabled && 'cursor-not-allowed opacity-60',
						className
					)
				})}
			>
				<span class="truncate">
					{#if loadingQuery && loadingQuery.isLoading}
						{loadingMessage || 'Loading...'}
					{:else if multiple && Array.isArray(value) && value.length > 0}
						{value.length} selected
					{:else if !multiple}
						{selectedLabel || value || placeholder}
					{:else}
						{placeholder}
					{/if}
				</span>
				<ChevronsUpDownIcon class="ml-2 h-4 w-4 shrink-0 opacity-50" />
			</Popover.Trigger>
			<Popover.Content class="w-full" align="center">
				<div class="border-b p-2">
					<div class="flex gap-2">
						<div class="relative flex-1">
							<SearchIcon
								class="absolute top-2.5 left-2 h-4 w-4 text-muted-foreground"
							/>
							<Input
								type="text"
								placeholder={config.itemName
									? `Search ${config.itemName}'s...`
									: 'Search...'}
								class="pl-8"
								value={searchValue}
								oninput={(e) => handleSearchInput(e.currentTarget.value)}
							/>
						</div>
						<Button
							variant="ghost"
							size="icon"
							class="h-9 w-9 shrink-0"
							onclick={() => query.refetch()}
							disabled={query.isLoading}
							title="Refresh"
						>
							<RefreshCwIcon
								class={cn('h-4 w-4', query.isFetching && 'animate-spin')}
							/>
						</Button>
					</div>
				</div>

				{#if multiple && Array.isArray(value) && value.length > 0}
					<div
						class="flex items-center justify-between border-b px-3 py-1 text-xs text-muted-foreground"
					>
						<div class="min-w-0">
							<span>{value.length} selected</span>
							{#if selectedNames}
								<p class="break-words text-foreground">{selectedNames}</p>
							{/if}
						</div>
						<Button
							variant="ghost"
							size="sm"
							class="h-6 gap-1 px-2 text-xs"
							onclick={clearSelection}
						>
							<XIcon class="h-3 w-3" />
							Clear
						</Button>
					</div>
				{/if}

				<div class="max-h-100 overflow-auto [&_td]:py-1.5">
					{#if query.isLoading || isSearching}
						<div class="p-4">
							<div class="flex items-center space-x-4">
								<Skeleton class="size-12 rounded-full" />
								<div class="space-y-2">
									<Skeleton class="h-4 w-62.5" />
									<Skeleton class="h-4 w-50" />
								</div>
							</div>
						</div>
					{:else if query.error}
						<div class="p-4 text-center text-sm text-destructive">
							Error: {query.error.message}
						</div>
					{:else if items.length === 0}
						<div class="p-8 text-center text-sm text-muted-foreground">
							<p>No items found</p>
						</div>
					{:else}
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head class="w-7.5"></Table.Head>
									{#each columns as column (column.key)}
										<Table.Head>{column.header}</Table.Head>
									{/each}
									{#if filter?.component}
										<Table.Head>
											{@const CustomComponent = filter.component}
											<CustomComponent
												class="w-3/4 justify-center text-muted-foreground"
											/>
										</Table.Head>
									{/if}
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each items as item, i (i)}
									{@const itemValue = getNestedValue(item, config.valueField)}
									{@const isSelected = multiple
										? Array.isArray(value) && value.includes(itemValue)
										: itemValue === value &&
											value !== undefined &&
											value !== null}
									{@const isFiltered =
										filter &&
										filter.action !== 'omit' &&
										!_.isEmpty(filter?.values) &&
										filter.values.includes(getNestedValue(item, filter.key))}
									{@const isDisabled =
										isFiltered && filter?.action === 'disable'}
									<Table.Row
										class={cn(
											'cursor-pointer hover:bg-muted/50',
											isFiltered &&
												filter?.action === 'highlight' &&
												'bg-green-50 dark:bg-green-900/20',
											isDisabled && 'cursor-not-allowed opacity-50'
										)}
										onclick={() => !isDisabled && selectItem(item)}
									>
										<Table.Cell class="text-center">
											<CheckIcon
												class={cn('h-4 w-4', !isSelected && 'text-transparent')}
											/>
										</Table.Cell>
										{#each columns as column (column.key)}
											<Table.Cell>
												{@const cellValue = getNestedValue(item, column.key)}
												{#if column.cell && typeof column.cell === 'function'}
													{@const rendered = column.cell(cellValue, item)}
													{#if typeof rendered === 'object' && 'component' in rendered}
														{@const Component = rendered.component}
														<Component {...rendered.props} />
													{:else}
														{rendered}
													{/if}
												{:else}
													{cellValue ?? '-'}
												{/if}
											</Table.Cell>
										{/each}
										{#if filter?.component}
											<Table.Cell>
												{#if isFiltered}
													{@const CustomComponent = filter.component}
													<CustomComponent class="w-3/4" />
												{/if}
											</Table.Cell>
										{/if}
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					{/if}
				</div>

				{#if hasMore || hasPrevious}
					<div
						class="flex items-center justify-between border-t p-2 text-xs text-muted-foreground"
					>
						<span>
							Showing {Number(skip) + 1}-{Math.min(
								Number(skip) + items.length,
								totalCount
							)} of {totalCount}
						</span>
						<div class="flex gap-1">
							<Button
								variant="ghost"
								size="sm"
								class="h-7 px-2"
								disabled={!hasPrevious}
								onclick={() =>
									(skip = BigInt(Math.max(0, Number(skip) - pageSize)))}
							>
								Previous
							</Button>
							<Button
								variant="ghost"
								size="sm"
								class="h-7 px-2"
								disabled={!hasMore}
								onclick={() => (skip = skip + BigInt(pageSize))}
							>
								Next
							</Button>
						</div>
					</div>
				{/if}

				{#if config.createUrl}
					<div class="flex justify-center border-t py-2">
						<a
							href={config.createUrl}
							target="_blank"
							rel="noopener noreferrer external"
							class="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
						>
							<PlusIcon class="h-3 w-3" />
							{config.itemName ? `Create ${config.itemName}` : 'Create'}
						</a>
					</div>
				{/if}
			</Popover.Content>
		</Popover.Root>
	</div>
	{#if config.refreshButton}
		<Button
			variant="outline"
			size="icon"
			class="h-9 w-9 shrink-0"
			onclick={refresh}
			disabled={disabled || query.isFetching}
			title={config.itemName
				? `Refresh ${config.itemName} list`
				: 'Refresh list'}
		>
			<RefreshCwIcon
				class={cn('h-4 w-4', query.isFetching && 'animate-spin')}
			/>
		</Button>
	{/if}
</div>
