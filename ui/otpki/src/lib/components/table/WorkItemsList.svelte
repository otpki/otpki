<script lang="ts">
	import { create } from '@bufbuild/protobuf';
	import {
		ChevronDownIcon,
		ChevronLeftIcon,
		ChevronRightIcon,
		ChevronsLeftIcon,
		ChevronsRightIcon,
		Clock,
		FileText,
		Users
	} from '@lucide/svelte';

	import EnumBadge from '#lib/components/badges/EnumBadge.svelte';
	import { Button } from '#lib/components/shadcn/ui/button';
	import * as DropdownMenu from '#lib/components/shadcn/ui/dropdown-menu';
	import { ScrollArea } from '#lib/components/shadcn/ui/scroll-area';
	import * as Select from '#lib/components/shadcn/ui/select';
	import { Separator } from '#lib/components/shadcn/ui/separator';
	import { Skeleton } from '#lib/components/shadcn/ui/skeleton';
	import { getWorkItemResourceView } from '#lib/components/workitem/workItemRegistry';
	import {
		createQuery,
		equalsFilter,
		getTotalCount,
		inFilter,
		paginationRequest,
		sort
	} from '#lib/pki-query';
	import { pluginRegistry } from '#lib/plugins/compiled';
	import { parseProtoTime } from '#lib/utils/protobuf-columns';
	import {
		type Resource,
		type WorkItem,
		WorkItemStatus
	} from '#proto/otpki/common/auth/v1/auth_pb';
	import type { Filter } from '#proto/otpki/pgprotopaginate/v1/query_pb';
	import { GetWorkItemListRequestSchema } from '#proto/otpki/public/auth/work_item/v1/work_item_pb';
	import { getWorkItemList } from '#proto/otpki/public/auth/work_item/v1/work_item-WorkItemService_connectquery';

	import ErrorDisplay from '../errors/ErrorDisplay.svelte';

	interface Props {
		onCountChange?: (count: number) => void;
		onSelect?: (item: WorkItem) => void;
		selectedId?: string | null;
		pageSize?: number;
		resourceTypes?: Resource[];
	}

	let {
		onCountChange,
		onSelect,
		selectedId = null,
		pageSize: initialPageSize = 10,
		resourceTypes
	}: Props = $props();

	const pageSizeOptions = [10, 20, 30, 50];

	const statusFilterOptions = [
		{ value: 'all', label: 'All Statuses' },
		{ value: '1', label: 'Pending' },
		{ value: '2', label: 'Approved' },
		{ value: '3', label: 'Rejected' },
		{ value: '4', label: 'Failed' }
	];

	let currentPageSize = $state(initialPageSize);
	let skip = $state(BigInt(0));
	let statusFilter = $state('1');

	const currentPage = $derived(Number(skip / BigInt(currentPageSize)));

	const queryFilters = $derived.by(() => {
		const filters: Filter[] = [];
		if (statusFilter !== 'all') {
			filters.push(equalsFilter('status', Number(statusFilter)));
		}
		if (resourceTypes?.length) {
			filters.push(inFilter('resource_type', resourceTypes));
		}
		return filters;
	});

	const workItemsQuery = $derived(
		createQuery(
			getWorkItemList,
			create(GetWorkItemListRequestSchema, {
				pagination: paginationRequest({
					pageSize: BigInt(currentPageSize),
					skip,
					filters: queryFilters,
					sort: [sort('created_at', 'desc')]
				})
			})
		)
	);

	const totalCount = $derived(getTotalCount(workItemsQuery.data));
	const pageCount = $derived(Math.ceil(totalCount / currentPageSize));
	const canPreviousPage = $derived(currentPage > 0);
	const canNextPage = $derived(currentPage < pageCount - 1);

	$effect(() => {
		onCountChange?.(totalCount);
	});
</script>

<div class="flex h-full flex-col">
	<ScrollArea class="min-h-0 flex-1">
		<div class="space-y-3 p-4">
			{#if workItemsQuery.isPending}
				{#each Array(3) as _, i (i)}
					<div class="space-y-3 rounded-xl border bg-card p-5">
						<div class="flex items-center gap-3">
							<Skeleton class="h-5 w-5 rounded-full" />
							<Skeleton class="h-4 w-48" />
							<Skeleton class="h-5 w-16 rounded-full" />
						</div>
						<Skeleton class="h-3 w-64" />
					</div>
				{/each}
			{:else if workItemsQuery.error}
				<ErrorDisplay
					error={workItemsQuery.error}
					message="Error loading work items"
				/>
			{:else if workItemsQuery.data?.data}
				{#if workItemsQuery.data.data.length === 0}
					<div class="py-8 text-center text-muted-foreground">
						<FileText class="mx-auto mb-4 h-12 w-12 opacity-50" />
						<p>No work items</p>
					</div>
				{:else}
					{#each workItemsQuery.data.data as item (item.id)}
						<button
							type="button"
							class="group w-full cursor-pointer rounded-xl border bg-card text-left shadow-sm transition-all hover:border-primary/30 hover:shadow-md"
							class:border-primary={selectedId === item.id}
							onclick={() => onSelect?.(item)}
						>
							<div class="flex items-center gap-2.5 px-5 pt-4 pb-3">
								<span class="text-base font-semibold">
									{getWorkItemResourceView(item.resourceType)?.workItemLabel ??
										'Work Item'} #{item.id.toString()}
								</span>
							</div>

							{#if item.description}
								<p class="px-5 pb-2 text-sm text-muted-foreground">
									{item.description}
								</p>
							{/if}

							<Separator />

							<div
								class="flex flex-wrap items-center gap-x-4 gap-y-1.5 px-5 py-3 text-xs text-muted-foreground"
							>
								<span class="inline-flex items-center gap-1">
									<FileText class="size-3" />
									{getWorkItemResourceView(item.resourceType)?.label ??
										pluginRegistry.permissions.labelFor(item.resourceType)} #{item.resourceId.toString()}
								</span>

								{#if item.approvals && item.approvals.length > 0}
									<span class="inline-flex items-center gap-1">
										<Users class="size-3" />
										{item.approvals.length} approval{item.approvals.length !== 1
											? 's'
											: ''}
									</span>
								{/if}

								{#if item.createdAt}
									<span class="inline-flex items-center gap-1">
										<Clock class="size-3" />
										{parseProtoTime(item.createdAt)}
									</span>
								{/if}

								<span class="ml-auto self-end">
									<EnumBadge
										name={WorkItemStatus[item.status]}
										value={item.status}
									/>
								</span>
							</div>
						</button>
					{/each}
				{/if}
			{/if}
		</div>
	</ScrollArea>

	<!-- Pagination -->
	<div class="flex items-center justify-between border-t px-4 py-2">
		<div class="flex items-center gap-3">
			<Select.Root
				type="single"
				value={statusFilter}
				onValueChange={(v) => {
					statusFilter = v;
					skip = BigInt(0);
				}}
			>
				<Select.Trigger class="h-7 w-30 text-xs">
					{statusFilterOptions.find((o) => o.value === statusFilter)?.label}
				</Select.Trigger>
				<Select.Content>
					{#each statusFilterOptions as opt (opt.value)}
						<Select.Item value={opt.value} label={opt.label}
							>{opt.label}</Select.Item
						>
					{/each}
				</Select.Content>
			</Select.Root>

			<div class="flex items-center gap-2">
				<span class="text-xs text-muted-foreground">Per page</span>
				<DropdownMenu.Root>
					<DropdownMenu.Trigger>
						{#snippet child({ props })}
							<Button
								{...props}
								variant="outline"
								size="sm"
								class="h-7 w-14 text-xs"
							>
								{currentPageSize}
								<ChevronDownIcon class="ml-1 h-3 w-3" />
							</Button>
						{/snippet}
					</DropdownMenu.Trigger>
					<DropdownMenu.Content align="start">
						{#each pageSizeOptions as size (size)}
							<DropdownMenu.Item
								onclick={() => {
									currentPageSize = size;
									skip = BigInt(0);
								}}
							>
								{size}
							</DropdownMenu.Item>
						{/each}
					</DropdownMenu.Content>
				</DropdownMenu.Root>
			</div>
		</div>

		{#if pageCount > 1}
			<div class="flex items-center gap-2">
				<span class="text-xs text-muted-foreground"
					>{currentPage + 1} / {pageCount}</span
				>
				<div class="flex items-center gap-1">
					<Button
						variant="outline"
						size="icon"
						class="hidden h-7 w-7 lg:flex"
						onclick={() => (skip = BigInt(0))}
						disabled={!canPreviousPage}
					>
						<ChevronsLeftIcon class="h-3 w-3" />
					</Button>
					<Button
						variant="outline"
						size="icon"
						class="h-7 w-7"
						onclick={() =>
							(skip = BigInt(Math.max(0, currentPage - 1) * currentPageSize))}
						disabled={!canPreviousPage}
					>
						<ChevronLeftIcon class="h-3 w-3" />
					</Button>
					<Button
						variant="outline"
						size="icon"
						class="h-7 w-7"
						onclick={() =>
							(skip = BigInt(
								Math.max(0, Math.min(pageCount - 1, currentPage + 1)) *
									currentPageSize
							))}
						disabled={!canNextPage}
					>
						<ChevronRightIcon class="h-3 w-3" />
					</Button>
					<Button
						variant="outline"
						size="icon"
						class="hidden h-7 w-7 lg:flex"
						onclick={() =>
							(skip = BigInt(Math.max(0, pageCount - 1) * currentPageSize))}
						disabled={!canNextPage}
					>
						<ChevronsRightIcon class="h-3 w-3" />
					</Button>
				</div>
			</div>
		{/if}
	</div>
</div>
