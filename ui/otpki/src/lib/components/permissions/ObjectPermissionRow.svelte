<script lang="ts">
	/* eslint-disable svelte/prefer-svelte-reactivity */
	import { create } from '@bufbuild/protobuf';
	import { Check, Circle, Plus, Search, X } from '@lucide/svelte';

	import { Button } from '#lib/components/shadcn/ui/button';
	import * as Popover from '#lib/components/shadcn/ui/popover';
	import { Skeleton } from '#lib/components/shadcn/ui/skeleton';
	import {
		createQuery,
		getTotalCount,
		ilikeFilter,
		inFilter,
		keepPreviousData,
		paginationRequest
	} from '#lib/pki-query';
	import { pluginRegistry } from '#lib/plugins/compiled';
	import { cn } from '#lib/utils/shadcn';
	import {
		Action,
		type Permission,
		Resource
	} from '#proto/otpki/common/auth/v1/auth_pb';

	import { RESOURCE_QUERY_MAP } from './resource-query-map';

	let {
		resource,
		actions,
		allActions,
		permissions,
		onToggle,
		onRemoveObject,
		onDirty,
		getPermissionState,
		getCellClass,
		disabled = false
	}: {
		resource: Resource;
		actions: Action[];
		allActions: Action[];
		permissions: Permission[];
		onToggle: (resource: Resource, action: Action, objectId: string) => void;
		onRemoveObject: (resource: Resource, objectId: string) => void;
		onDirty: () => void;
		getPermissionState: (
			permissions: Permission[],
			resource: Resource,
			action: Action,
			objectId: string
		) => string;
		getCellClass: (state: string) => string;
		disabled?: boolean;
	} = $props();

	const config = $derived(
		pluginRegistry.permissions.objectQuery(resource) ??
			RESOURCE_QUERY_MAP[resource]
	);

	// Accordion state
	const pageSize = 10;
	let skip = $state(BigInt(0));
	let searchValue = $state('');
	let debouncedSearch = $state('');
	let debounceTimer: ReturnType<typeof setTimeout>;

	function handleSearchInput(e: Event) {
		searchValue = (e.target as HTMLInputElement).value;
		clearTimeout(debounceTimer);
		debounceTimer = setTimeout(() => {
			debouncedSearch = searchValue;
			skip = BigInt(0);
		}, 300);
	}

	// IDs that have object-level perms
	const objectIdsWithPermissions = $derived([
		...new Set(
			permissions
				.filter((p) => p.resourceType === resource && !!p.objectId)
				.map((p) => p.objectId)
		)
	]);

	let pinnedObjectIds = $state<Set<string>>(new Set());
	let removedObjectIds = $state<Set<string>>(new Set());

	const combinedIds = $derived.by(() => {
		for (const id of objectIdsWithPermissions) {
			if (id && !removedObjectIds.has(id) && !pinnedObjectIds.has(id)) {
				pinnedObjectIds.add(id);
			}
		}
		return [...pinnedObjectIds].sort();
	});

	const hasObjectIds = $derived(combinedIds.length > 0);

	const queryInput = $derived.by(() => {
		if (!config || !hasObjectIds) return undefined;
		const filters = [inFilter('id', combinedIds)];
		if (debouncedSearch) {
			filters.push(ilikeFilter(config.displayField, debouncedSearch));
		}
		return create(config.requestSchema, {
			pagination: paginationRequest({
				pageSize: BigInt(pageSize),
				skip,
				filters
			})
		});
	});

	const query = $derived(
		config && hasObjectIds
			? createQuery(config.method, queryInput, {
					placeholderData: keepPreviousData
				})
			: null
	);
	const rawItems = $derived(
		query?.data
			? (((query.data as { data?: unknown[] }).data || []) as Record<
					string,
					unknown
				>[])
			: []
	);

	// NOTE: Have to track old items to prevent query flash from DOM update
	let lastItems: Record<string, unknown>[] = [];
	let lastTotalCount = 0;
	const items = $derived.by(() => {
		if (rawItems.length > 0 || !query?.isLoading) {
			lastItems = rawItems;
			return rawItems;
		}
		return lastItems;
	});
	const totalCount = $derived.by(() => {
		const count = getTotalCount(query?.data);
		if (count > 0 || !query?.isLoading) {
			lastTotalCount = count;
			return count;
		}
		return lastTotalCount;
	});
	const hasMore = $derived(totalCount > Number(skip) + items.length);
	const hasPrevious = $derived(skip > BigInt(0));

	// Popover state
	let triggerEl = $state<HTMLElement | null>(null);
	let popoverOpen = $state(false);
	let anchorRect = $state<DOMRect>(new DOMRect());
	const virtualAnchor = { getBoundingClientRect: () => anchorRect };
	let addSkip = $state(BigInt(0));
	let addSearchValue = $state('');
	let addDebouncedSearch = $state('');
	let addDebounceTimer: ReturnType<typeof setTimeout>;

	function handleAddSearchInput(e: Event) {
		addSearchValue = (e.target as HTMLInputElement).value;
		clearTimeout(addDebounceTimer);
		addDebounceTimer = setTimeout(() => {
			addDebouncedSearch = addSearchValue;
			addSkip = BigInt(0);
		}, 300);
	}

	const accordionIdSet = $derived(pinnedObjectIds);

	const addQueryInput = $derived.by(() => {
		if (!config) return undefined;
		const filters = addDebouncedSearch
			? [ilikeFilter(config.displayField, addDebouncedSearch)]
			: [];
		return create(config.requestSchema, {
			pagination: paginationRequest({
				pageSize: BigInt(pageSize),
				skip: addSkip,
				filters
			})
		});
	});

	const addQuery = $derived(
		config && popoverOpen
			? createQuery(config.method, addQueryInput, {
					placeholderData: keepPreviousData
				})
			: null
	);
	const addItems = $derived(
		addQuery?.data
			? (((addQuery.data as { data?: unknown[] }).data || []) as Record<
					string,
					unknown
				>[])
			: []
	);
	const addTotalCount = $derived(getTotalCount(addQuery?.data));
	const addHasMore = $derived(
		addTotalCount > Number(addSkip) + addItems.length
	);
	const addHasPrevious = $derived(addSkip > BigInt(0));

	function addObject(objectId: string) {
		const nextRemoved = new Set(removedObjectIds);
		nextRemoved.delete(objectId);
		removedObjectIds = nextRemoved;
		pinnedObjectIds = new Set([...pinnedObjectIds, objectId]);
		onDirty();
	}

	function removeObject(objectId: string) {
		onRemoveObject(resource, objectId);
		removedObjectIds = new Set([...removedObjectIds, objectId]);
		const next = new Set(pinnedObjectIds);
		next.delete(objectId);
		pinnedObjectIds = next;
	}
</script>

{#if !config}
	<div class="px-6 py-3 text-sm text-muted-foreground">
		No objects available for this resource type.
	</div>
{:else}
	<div class="bg-muted/10">
		<!-- Search + Add -->
		<div
			class="flex items-center justify-between border-t border-muted/30 py-1 pr-3 pl-10"
		>
			<div class="relative w-1/2 max-w-xs">
				{#if hasObjectIds}
					<Search
						class="absolute top-1/2 left-0 h-3 w-3 -translate-y-1/2 text-muted-foreground/50"
					/>
					<input
						type="text"
						placeholder="Filter..."
						value={searchValue}
						oninput={handleSearchInput}
						class="h-5 w-full rounded border-none bg-transparent pr-2 pl-4 text-xs text-foreground outline-none placeholder:text-muted-foreground/40"
					/>
				{:else}
					<span class="text-xs leading-5 text-muted-foreground">
						No object-level permissions.
					</span>
				{/if}
			</div>
			<Popover.Root
				bind:open={popoverOpen}
				onOpenChange={(open) => {
					if (open) {
						addSearchValue = '';
						addDebouncedSearch = '';
						addSkip = BigInt(0);
						skip = BigInt(0);
						if (triggerEl) {
							// Snapshot trigger position so the popover never moves
							anchorRect = triggerEl.getBoundingClientRect();
						}
					}
				}}
			>
				<Popover.Trigger
					bind:ref={triggerEl}
					class="inline-flex h-6 cursor-pointer items-center gap-1 rounded-md px-2 text-xs font-medium hover:bg-accent hover:text-accent-foreground"
					{disabled}
				>
					<Plus class="h-3 w-3" />
					Modify Objects
				</Popover.Trigger>
				<Popover.Content
					side="bottom"
					align="end"
					sideOffset={4}
					class="w-80 p-0"
					customAnchor={virtualAnchor}
					strategy="fixed"
				>
					<!-- Search -->
					<div class="flex items-center border-b border-muted/30 px-3 py-1">
						<div class="relative w-full">
							<Search
								class="absolute top-1/2 left-0 h-3 w-3 -translate-y-1/2 text-muted-foreground/50"
							/>
							<input
								type="text"
								placeholder="Search..."
								value={addSearchValue}
								oninput={handleAddSearchInput}
								class="h-5 w-full rounded border-none bg-transparent pr-2 pl-4 text-xs text-foreground outline-none placeholder:text-muted-foreground/40"
							/>
						</div>
					</div>

					<!-- List -->
					<div class="h-75 overflow-y-auto">
						{#if addQuery?.isLoading && !addItems.length}
							<div class="space-y-1 px-3 py-2">
								{#each Array(5) as _, i (i)}
									<Skeleton class="h-5 w-full" />
								{/each}
							</div>
						{:else if addItems.length === 0}
							<div class="px-3 py-4 text-center text-xs text-muted-foreground">
								{#if addDebouncedSearch}
									No results for "{addDebouncedSearch}"
								{:else}
									No objects found.
								{/if}
							</div>
						{:else}
							{#each addItems as item (item.id)}
								{@const objectId = String(item.id)}
								{@const displayValue = config.getDisplayValue
									? config.getDisplayValue(item)
									: (item[config.displayField] ?? item.id)}
								{@const alreadyAdded = accordionIdSet.has(objectId)}
								<button
									class={cn(
										'flex w-full cursor-pointer items-center gap-2 border-b border-muted/30 px-3 py-1.5 text-left text-xs transition-colors last:border-b-0',
										alreadyAdded
											? 'text-muted-foreground hover:bg-destructive/10'
											: 'hover:bg-muted/50'
									)}
									onclick={() =>
										alreadyAdded ? removeObject(objectId) : addObject(objectId)}
									{disabled}
								>
									{#if alreadyAdded}
										<X class="h-3 w-3 shrink-0 text-muted-foreground/50" />
									{:else}
										<Plus class="h-3 w-3 shrink-0 text-muted-foreground" />
									{/if}
									<span class="min-w-0 flex-1 truncate">
										<span class={alreadyAdded ? '' : 'font-medium'}
											>{displayValue}</span
										>
										{#if config.getDisplayValue || config.displayField !== 'id'}
											<span class="ml-1 text-muted-foreground/70"
												>#{String(item.id)}</span
											>
										{/if}
									</span>
								</button>
							{/each}
						{/if}
					</div>

					<!-- Paginates -->
					{#if addHasMore || addHasPrevious}
						<div
							class="flex items-center justify-between border-t border-muted/30 px-3 py-1 text-xs text-muted-foreground"
						>
							<span>
								{Number(addSkip) + 1}–{Math.min(
									Number(addSkip) + addItems.length,
									addTotalCount
								)} of {addTotalCount}
							</span>
							<div class="flex gap-1">
								<Button
									variant="ghost"
									size="sm"
									class="h-5 px-1.5 text-xs"
									disabled={!addHasPrevious}
									onclick={() =>
										(addSkip = BigInt(Math.max(0, Number(addSkip) - pageSize)))}
								>
									Prev
								</Button>
								<Button
									variant="ghost"
									size="sm"
									class="h-5 px-1.5 text-xs"
									disabled={!addHasMore}
									onclick={() => (addSkip = addSkip + BigInt(pageSize))}
								>
									Next
								</Button>
							</div>
						</div>
					{/if}
				</Popover.Content>
			</Popover.Root>
		</div>

		<!-- Objects w/ perms + added -->
		{#if hasObjectIds && query?.isLoading && !items.length}
			<div
				class="flex items-center justify-center border-t border-muted/30 py-3"
			>
				<span class="text-xs text-muted-foreground">Loading...</span>
			</div>
		{:else if hasObjectIds}
			{#each items as item (item.id)}
				{@const objectId = String(item.id)}
				{@const displayValue = config.getDisplayValue
					? config.getDisplayValue(item)
					: (item[config.displayField] ?? item.id)}
				<div
					class="grid items-center border-t border-muted/30"
					style="grid-template-columns: 1fr repeat({allActions.length}, minmax(60px, 80px));"
				>
					<div class="truncate px-3 py-2 pl-10 text-xs">
						<span class="font-medium">{displayValue}</span>
						{#if config.getDisplayValue || config.displayField !== 'id'}
							<span class="ml-1 text-muted-foreground">#{String(item.id)}</span>
						{/if}
					</div>
					{#each allActions as action, i (i)}
						{@const hasAction =
							action === Action.UNSPECIFIED ||
							actions.some((a) => Number(a) === Number(action))}
						{@const state = hasAction
							? getPermissionState(permissions, resource, action, objectId)
							: 'unavailable'}
						<div class="px-3 py-2 text-center">
							{#if !hasAction}
								<span class="text-muted-foreground/30">-</span>
							{:else}
								<button
									class={cn(
										'mx-auto flex h-7 w-7 cursor-pointer items-center justify-center rounded',
										'transition-all duration-150 focus:ring-2 focus:ring-primary focus:ring-offset-1 focus:outline-none active:scale-95',
										getCellClass(state)
									)}
									onclick={() => onToggle(resource, action, objectId)}
									title="Click to cycle"
									{disabled}
								>
									{#if state === 'allowed' || state === 'inherited-allowed'}
										<Check class="h-4 w-4" />
									{:else if state === 'denied' || state === 'inherited-denied'}
										<X class="h-4 w-4" />
									{:else}
										<Circle class="h-4 w-4" />
									{/if}
								</button>
							{/if}
						</div>
					{/each}
				</div>
			{/each}

			<!-- Empty/no objs -->
			{#if items.length === 0}
				<div
					class="grid items-center border-t border-muted/30"
					style="grid-template-columns: 1fr repeat({allActions.length}, minmax(60px, 80px));"
				>
					<div
						class="flex h-11 items-center truncate px-3 pl-10 text-xs text-muted-foreground"
					>
						{#if debouncedSearch}
							No results for "{debouncedSearch}"
						{:else}
							No objects found.
						{/if}
					</div>
				</div>
			{/if}

			<!-- Paginates -->
			{#if hasMore || hasPrevious}
				<div
					class="flex items-center justify-between border-t border-muted/30 px-3 py-1.5 pl-10 text-xs text-muted-foreground"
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
							class="h-6 px-2 text-xs"
							disabled={!hasPrevious}
							onclick={() =>
								(skip = BigInt(Math.max(0, Number(skip) - pageSize)))}
						>
							Previous
						</Button>
						<Button
							variant="ghost"
							size="sm"
							class="h-6 px-2 text-xs"
							disabled={!hasMore}
							onclick={() => (skip = skip + BigInt(pageSize))}
						>
							Next
						</Button>
					</div>
				</div>
			{/if}
		{/if}
	</div>
{/if}
