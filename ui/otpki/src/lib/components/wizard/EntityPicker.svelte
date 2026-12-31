<script lang="ts">
	import { create } from '@bufbuild/protobuf';
	import { CircleAlert, RefreshCwIcon, SearchIcon } from '@lucide/svelte';

	import { Button } from '#lib/components/shadcn/ui/button';
	import { Input } from '#lib/components/shadcn/ui/input';
	import type { EntityDescriptor } from '#lib/entities';
	import {
		createQuery,
		getTotalCount,
		ilikeFilter,
		orFilterGroup,
		paginationRequest,
		sort
	} from '#lib/pki-query';
	import { cn } from '#lib/utils/shadcn';

	interface Props {
		entity: EntityDescriptor;
		value?: string;
		onselect?: (value: string, label: string) => void;
	}

	let { entity, value = $bindable(''), onselect }: Props = $props();

	const list = $derived(entity.list);

	const pageSize = 25;
	let skip = $state(0n);
	let searchValue = $state('');
	let debouncedSearchValue = $state('');
	let searchTimeout: ReturnType<typeof setTimeout> | undefined;

	function handleSearchInput(val: string) {
		searchValue = val;
		clearTimeout(searchTimeout);
		searchTimeout = setTimeout(() => {
			debouncedSearchValue = val;
			skip = 0n;
		}, 400);
	}

	$effect(() => () => clearTimeout(searchTimeout));

	const input = $derived.by(() => {
		if (!list) return null;
		// Server-side ilike over the label/description fields, same as
		// QueryField's popover search
		const fields = [
			...new Set([list.labelField, list.descriptionField])
		].filter((f): f is string => !!f);
		const filterGroups =
			debouncedSearchValue && fields.length > 0
				? [
						orFilterGroup(
							fields.map((f) => ilikeFilter(f, debouncedSearchValue))
						)
					]
				: [];
		return create(list.requestSchema, {
			pagination: paginationRequest({
				pageSize: BigInt(pageSize),
				skip,
				sort: [sort(list.labelField, 'asc')],
				filterGroups
			})
		});
	});

	const query = $derived(
		list && input ? createQuery(list.method, input) : null
	);
	const items = $derived(
		((query?.data as { data?: unknown[] } | undefined)?.data ?? []) as Record<
			string,
			unknown
		>[]
	);
	const totalCount = $derived(getTotalCount(query?.data));
	const hasMore = $derived(totalCount > Number(skip) + items.length);
	const hasPrevious = $derived(skip > 0n);

	function select(item: Record<string, unknown>) {
		if (!list) return;
		value = String(item[list.valueField] ?? '');
		onselect?.(value, String(item[list.labelField] ?? ''));
	}
</script>

{#if !list}
	<p class="text-sm text-muted-foreground">This resource cannot be browsed.</p>
{:else}
	<div class="flex gap-2 border-b px-4 py-2">
		<div class="relative flex-1">
			<SearchIcon
				class="absolute top-2.5 left-2 h-4 w-4 text-muted-foreground"
			/>
			<Input
				type="text"
				placeholder="Search {entity.entityName.toLowerCase()}s…"
				class="pl-8"
				value={searchValue}
				oninput={(e) => handleSearchInput(e.currentTarget.value)}
			/>
		</div>
		<Button
			variant="ghost"
			size="icon"
			class="h-9 w-9 shrink-0"
			onclick={() => query?.refetch()}
			disabled={!query || query.isLoading}
			title="Refresh"
		>
			<RefreshCwIcon
				class={cn('h-4 w-4', query?.isFetching && 'animate-spin')}
			/>
		</Button>
	</div>

	{#if query?.isPending}
		<p class="p-4 text-sm text-muted-foreground">
			Loading {entity.entityName.toLowerCase()}s…
		</p>
	{:else if query?.error}
		<div class="flex items-center gap-2 p-4 text-sm text-red-600">
			<CircleAlert class="h-4 w-4" />
			Failed to load: {query.error.message}
		</div>
	{:else if items.length === 0}
		<p class="p-4 text-sm text-muted-foreground">
			No existing {entity.entityName.toLowerCase()}s found.
		</p>
	{:else}
		<div class="max-h-96 space-y-2 overflow-y-auto p-4">
			{#each items as item (String(item[list.valueField]))}
				{@const itemValue = String(item[list.valueField] ?? '')}
				{@const itemLabel = String(item[list.labelField] ?? itemValue)}
				{@const itemDescription = list.descriptionField
					? String(item[list.descriptionField] ?? '')
					: ''}
				<button
					type="button"
					onclick={() => select(item)}
					class={cn(
						'w-full rounded-lg border px-4 py-3 text-left transition-colors',
						value === itemValue
							? 'border-primary bg-primary/5 ring-1 ring-primary'
							: 'hover:bg-muted/40'
					)}
				>
					<div class="text-sm font-medium">{itemLabel}</div>
					{#if itemDescription}
						<div class="mt-0.5 line-clamp-2 text-xs text-muted-foreground">
							{itemDescription}
						</div>
					{/if}
					<div class="mt-0.5 font-mono text-xs text-muted-foreground/70">
						{itemValue}
					</div>
				</button>
			{/each}
		</div>

		{#if hasMore || hasPrevious}
			<div
				class="flex items-center justify-between border-t px-4 py-2 text-xs text-muted-foreground"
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
						onclick={() => (skip = skip - BigInt(pageSize))}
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
	{/if}
{/if}
