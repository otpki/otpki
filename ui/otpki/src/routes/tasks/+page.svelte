<script lang="ts">
	import { create } from '@bufbuild/protobuf';
	import { ClipboardList, ListFilter, RefreshCw } from '@lucide/svelte';

	import ErrorDisplay from '#lib/components/errors/ErrorDisplay.svelte';
	import { Button } from '#lib/components/shadcn/ui/button';
	import { Skeleton } from '#lib/components/shadcn/ui/skeleton';
	import FilterBuilder from '#lib/components/table/FilterBuilder.svelte';
	import TaskDetail from '#lib/components/tasks/TaskDetail.svelte';
	import TaskTimeline from '#lib/components/tasks/TaskTimeline.svelte';
	import { DataPanel } from '#lib/panels';
	import {
		createQuery,
		getTotalCount,
		noValueOperators,
		paginationInfoRequest,
		paginationRequest,
		sort
	} from '#lib/pki-query';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import { cn } from '#lib/utils';
	import { generateColumnsFromSchema } from '#lib/utils/protobuf-columns';
	import {
		type TaskLogEntry,
		TaskLogEntrySchema
	} from '#proto/otpki/common/core/task_log/v1/task_log_pb';
	import type {
		Filter,
		FilterGroup
	} from '#proto/otpki/pgprotopaginate/v1/query_pb';
	import { GetTaskLogListRequestSchema } from '#proto/otpki/public/issuance/task_log/v1/task_log_pb';
	import { getTaskLogList } from '#proto/otpki/public/issuance/task_log/v1/task_log-TaskLogService_connectquery';

	setHeaderTitle('Tasklog');

	const PAGE_INCREMENT = 25;

	let isPanelOpen = $state(false);
	let selectedRow = $state<TaskLogEntry | null>(null);

	const handleSelect = (entry: TaskLogEntry) => {
		selectedRow = entry;
		isPanelOpen = true;
	};

	// Filters live only for the session - nothing is persisted or seeded,
	// so the log never opens with a pre-applied queue/state restriction
	let filters = $state<Filter[]>([]);
	let filterGroups = $state<FilterGroup[]>([]);
	let limit = $state(PAGE_INCREMENT);

	function handleFiltersChange(newFilters: Filter[]) {
		filters = newFilters;
		limit = PAGE_INCREMENT;
	}

	function handleFilterGroupsChange(newFilterGroups: FilterGroup[]) {
		filterGroups = newFilterGroups;
		limit = PAGE_INCREMENT;
	}

	// Field metadata drives the filter builder (same source QueryDataTable uses)
	const columnsInfoQuery = createQuery(getTaskLogList, () =>
		create(GetTaskLogListRequestSchema, {
			pagination: paginationInfoRequest()
		})
	);
	const paginationInfoColumns = $derived(
		columnsInfoQuery.data?.pagination?.paginationInfo?.columns ?? []
	);
	const columns = generateColumnsFromSchema(TaskLogEntrySchema, {});

	const activeFilters = $derived(
		filters.filter(
			(f) =>
				noValueOperators.has(f.operator) || (f.values && f.values.length > 0)
		)
	);

	const queryInput = $derived(
		create(GetTaskLogListRequestSchema, {
			pagination: paginationRequest({
				pageSize: BigInt(limit),
				sort: [sort('updated_at', 'desc')],
				filters: activeFilters,
				filterGroups
			})
		})
	);

	const query = createQuery(getTaskLogList, () => queryInput);

	const entries = $derived(query.data?.data ?? []);
	const totalCount = $derived(getTotalCount(query.data));
	const hasMore = $derived(entries.length < totalCount);
</script>

<div class="flex h-full flex-col">
	<DataPanel
		bind:isOpen={isPanelOpen}
		class="min-h-0 flex-1"
		collapsible={true}
	>
		<div class="h-full overflow-y-auto">
			<div class="mx-auto flex w-full max-w-4xl flex-col gap-4 px-6 py-6">
				{#if paginationInfoColumns.length > 0}
					<FilterBuilder
						{columns}
						{paginationInfoColumns}
						{filters}
						{filterGroups}
						onFiltersChange={handleFiltersChange}
						onFilterGroupsChange={handleFilterGroupsChange}
					>
						{#snippet addButtonArea(addFilter, addFilterGroup, canAdd)}
							<div class="flex items-center justify-between gap-4">
								{#if canAdd}
									<div class="flex gap-2">
										<Button variant="outline" size="sm" onclick={addFilter}>
											<ListFilter class="mr-2 h-4 w-4" />
											Add Filter
										</Button>
										<Button
											variant="outline"
											size="sm"
											onclick={addFilterGroup}
										>
											<ListFilter class="mr-2 h-4 w-4" />
											Add Filter Group
										</Button>
									</div>
								{:else}
									<div></div>
								{/if}
								<div class="flex items-center gap-3">
									<span class="text-xs text-muted-foreground">
										{totalCount}
										{totalCount === 1 ? 'entry' : 'entries'}
									</span>
									<Button
										variant="ghost"
										size="icon"
										class="size-8"
										aria-label="Refresh"
										onclick={() => query.refetch()}
									>
										<RefreshCw
											class={cn('size-4', query.isFetching && 'animate-spin')}
										/>
									</Button>
								</div>
							</div>
						{/snippet}
					</FilterBuilder>
				{/if}

				{#if query.isLoading}
					<div class="space-y-2 pt-2">
						{#each [1, 2, 3] as group (group)}
							<Skeleton class="h-4 w-28" />
							<div class="relative ml-2.5 space-y-3">
								<div
									class="absolute top-0 bottom-2 left-[9px] w-px bg-border"
								></div>
								{#each [1, 2, 3] as item (item)}
									<div class="flex items-start gap-3 py-1">
										<Skeleton class="size-5 shrink-0 rounded-full" />
										<Skeleton class="h-20 flex-1 rounded-lg" />
									</div>
								{/each}
							</div>
						{/each}
					</div>
				{:else if query.error}
					<div
						class="flex flex-col items-center justify-center rounded-md border py-12"
					>
						<h3 class="mb-2 text-lg font-semibold">Error Loading Tasklog</h3>
						<ErrorDisplay error={query.error} />
					</div>
				{:else if entries.length === 0}
					<div
						class="flex flex-col items-center justify-center rounded-md border py-16 text-center"
					>
						<div class="mb-4 rounded-full bg-muted p-4">
							<ClipboardList class="h-8 w-8 text-muted-foreground" />
						</div>
						<h3 class="mb-1 text-lg font-semibold">No task log entries</h3>
						<p class="text-sm text-muted-foreground">
							{activeFilters.length > 0 || filterGroups.length > 0
								? 'No entries match the current filters.'
								: 'Tasks will appear here as the queue processes them.'}
						</p>
					</div>
				{:else}
					<TaskTimeline
						{entries}
						selectedId={selectedRow?.id}
						onSelect={handleSelect}
					/>

					<div
						class="flex items-center justify-between border-t pt-4 text-xs text-muted-foreground"
					>
						<span>
							Showing {entries.length} of {totalCount}
							{totalCount === 1 ? 'entry' : 'entries'}
						</span>
						{#if hasMore}
							<Button
								variant="outline"
								size="sm"
								disabled={query.isFetching}
								onclick={() => (limit += PAGE_INCREMENT)}
							>
								{#if query.isFetching}
									<RefreshCw class="mr-2 h-4 w-4 animate-spin" />
								{/if}
								Load more
							</Button>
						{/if}
					</div>
				{/if}
			</div>
		</div>

		{#snippet panel()}
			{#if selectedRow}
				<TaskDetail entry={selectedRow} />
			{/if}
		{/snippet}
	</DataPanel>
</div>
