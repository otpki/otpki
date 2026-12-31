<script lang="ts">
	import { timestampMs } from '@bufbuild/protobuf/wkt';
	import {
		ArchiveX,
		ArrowRight,
		CircleCheck,
		Inbox,
		Layers
	} from '@lucide/svelte';

	import { buttonVariants } from '#lib/components/shadcn/ui/button';
	import {
		Card,
		CardAction,
		CardContent,
		CardDescription,
		CardHeader,
		CardTitle
	} from '#lib/components/shadcn/ui/card';
	import { Skeleton } from '#lib/components/shadcn/ui/skeleton';
	import * as Tooltip from '#lib/components/shadcn/ui/tooltip';
	import {
		createQueries,
		createQuery,
		equalsFilter,
		paginationRequest,
		skipToken
	} from '#lib/pki-query';
	import { cn, formatDate } from '#lib/utils';
	import {
		type TaskLogEntry,
		type TaskQueueInfo,
		TaskState
	} from '#proto/otpki/common/core/task_log/v1/task_log_pb';
	import {
		getTaskLogList,
		getTaskQueueInfo,
		getTaskQueues
	} from '#proto/otpki/public/issuance/task_log/v1/task_log-TaskLogService_connectquery';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	import ErrorDisplay from '../errors/ErrorDisplay.svelte';

	let { class: className }: { class?: string } = $props();

	const truncate = (s: string, n = 60) =>
		s.length > n ? `${s.slice(0, n)}…` : s;

	const formatTaskType = (taskType: string) =>
		taskType.replace('TASK_TYPE_', '').replaceAll('_', ' ');

	// Only tasks queued to be run - task history is not a queue
	const backlogStates = [
		{ key: 'active', label: 'Active', color: 'var(--chart-1)' },
		{ key: 'retry', label: 'Retry', color: 'var(--chart-3)' },
		{ key: 'pending', label: 'Pending', color: 'var(--chart-4)' },
		{ key: 'scheduled', label: 'Scheduled', color: 'var(--chart-2)' }
	] as const;

	type StateKey =
		(typeof backlogStates)[number]['key'] | 'completed' | 'archived';

	function stateCounts(info: TaskQueueInfo): Record<StateKey, number> {
		const counts = {
			active: Number(info.activeCount),
			retry: Number(info.retryCount),
			scheduled: Number(info.scheduledCount),
			archived: Number(info.archivedCount),
			completed: Number(info.completedCount)
		};
		const known = Object.values(counts).reduce((sum, n) => sum + n, 0);
		return {
			...counts,
			pending: Math.max(0, Number(info.currentTaskCount) - known)
		};
	}

	const DETAIL_SAMPLE = 100;
	const RECENT_SAMPLE = 50;

	const queuesQuery = $derived(createQuery(getTaskQueues, {}));
	const queueNames = $derived(queuesQuery.data?.data ?? []);

	// Selected queue for the detail + recent sections
	let queueIndex = $state(0);
	const clampedIndex = $derived(
		Math.min(queueIndex, Math.max(queueNames.length - 1, 0))
	);
	const currentQueue = $derived(queueNames[clampedIndex] ?? '');

	// Info for every queue so the selector rows can show backlog at a glance
	const infoQueries = $derived(
		createQueries(
			queueNames.map((queue: string) => ({
				schema: getTaskQueueInfo,
				input: { queue }
			})),
			{}
		)
	);

	const queueSummaries = $derived(
		queueNames.map((name: string, i: number) => {
			const query = infoQueries[i];
			const queueInfo = query?.data?.info;
			const counts = queueInfo ? stateCounts(queueInfo) : undefined;
			const segments = counts
				? backlogStates
						.map((state) => ({ ...state, count: counts[state.key] }))
						.filter((segment) => segment.count > 0)
				: [];
			return {
				name,
				pending: query?.isPending ?? true,
				error: query?.error?.message,
				info: queueInfo,
				segments,
				backlog: segments.reduce((sum, segment) => sum + segment.count, 0),
				archived: counts?.archived ?? 0
			};
		})
	);

	const selected = $derived(queueSummaries[clampedIndex]);
	const info = $derived(selected?.info);
	const segments = $derived(selected?.segments ?? []);
	const backlog = $derived(selected?.backlog ?? 0);
	const archivedCount = $derived(selected?.archived ?? 0);

	// Per-state drill-down
	const detailableStates: { key: StateKey; state: TaskState }[] = [
		{ key: 'active', state: TaskState.ACTIVE },
		{ key: 'retry', state: TaskState.RETRY },
		{ key: 'pending', state: TaskState.PENDING },
		{ key: 'scheduled', state: TaskState.SCHEDULED },
		{ key: 'archived', state: TaskState.ARCHIVED }
	];

	const detailSpecs = $derived(
		!info
			? []
			: detailableStates.filter(({ key }) =>
					key === 'archived'
						? archivedCount > 0
						: segments.some((segment) => segment.key === key)
				)
	);

	const detailQueries = $derived(
		createQueries(
			detailSpecs.map((spec) => ({
				schema: getTaskLogList,
				input: {
					pagination: paginationRequest({
						pageSize: BigInt(DETAIL_SAMPLE),
						filters: [
							equalsFilter('queue', currentQueue),
							equalsFilter('state', spec.state)
						]
					})
				}
			})),
			{}
		)
	);

	type StateDetail = {
		// task type -> count
		types: { type: string; count: number }[];
		sampled: number;
		first?: TaskLogEntry;
	};

	const details = $derived.by(() => {
		const out: Partial<Record<StateKey, StateDetail>> = {};
		detailSpecs.forEach((spec, i) => {
			const entries = detailQueries[i]?.data?.data;
			if (!entries?.length) return;
			const typeCounts: Record<string, number> = {};
			for (const entry of entries) {
				typeCounts[entry.taskType] = (typeCounts[entry.taskType] ?? 0) + 1;
			}
			out[spec.key] = {
				types: Object.entries(typeCounts)
					.map(([type, count]) => ({ type, count }))
					.sort((a, b) => b.count - a.count),
				sampled: entries.length,
				first: entries[0]
			};
		});
		return out;
	});

	function typeBreakdown(detail: StateDetail): string {
		const shown = detail.types
			.slice(0, 3)
			.map((t) => `${formatTaskType(t.type)} ×${t.count}`)
			.join(' · ');
		const more =
			detail.types.length > 3 ? ` +${detail.types.length - 3} more` : '';
		return shown + more;
	}

	// Single type state shows just name
	function singleType(detail: StateDetail | undefined, count: number) {
		return !!detail && detail.types.length === 1 && detail.sampled >= count;
	}

	// Recent completions for the current queue
	const recentQuery = $derived(
		createQuery(
			getTaskLogList,
			currentQueue
				? {
						pagination: paginationRequest({
							pageSize: BigInt(RECENT_SAMPLE),
							filters: [
								equalsFilter('queue', currentQueue),
								equalsFilter('state', TaskState.COMPLETED)
							]
						})
					}
				: skipToken
		)
	);

	type TaskGroup = { taskType: string; count: number; latest: TaskLogEntry };

	const recentGroups = $derived.by(() => {
		const sorted = (recentQuery.data?.data ?? [])
			.filter((entry: TaskLogEntry) => entry.completedAt)
			.sort(
				(a: TaskLogEntry, b: TaskLogEntry) =>
					timestampMs(b.completedAt!) - timestampMs(a.completedAt!)
			);
		const out: TaskGroup[] = [];
		for (const entry of sorted) {
			const last = out.at(-1);
			if (last && last.taskType === entry.taskType) {
				last.count += 1;
				continue;
			}
			out.push({ taskType: entry.taskType, count: 1, latest: entry });
		}
		return out;
	});

	// Fk link nav, but we cant use id here, so task type it is
	function openInTaskLog() {
		const path = resolve('tasks');
		const params =
			`col=state&op=EQUALS&val=${encodeURIComponent(TaskState.COMPLETED)}` +
			`&col1=queue&op1=EQUALS&val1=${encodeURIComponent(currentQueue)}`;
		const url = `${path}?${params}`;
		if (page.url.pathname.includes(path)) {
			window.location.href = url;
		}

		// eslint-disable-next-line svelte/no-navigation-without-resolve
		goto(url);
	}
</script>

<Card class={cn('flex flex-col gap-3 overflow-hidden py-4', className)}>
	<CardHeader class="shrink-0 px-4">
		<CardTitle class="text-base">Task Queues</CardTitle>
		<CardDescription class="text-xs">Background jobs by queue</CardDescription>
		<CardAction>
			<a
				class={buttonVariants({ variant: 'ghost', size: 'sm' })}
				href={resolve('tasks')}>View log <ArrowRight /></a
			>
		</CardAction>
	</CardHeader>
	<CardContent class="flex min-h-0 flex-1 flex-col gap-2 px-4">
		{#if queuesQuery.isPending}
			<Skeleton class="h-4 w-40" />
			<Skeleton class="h-5 w-24" />
			<Skeleton class="h-3 w-full" />
			<Skeleton class="h-3 w-32" />
		{:else if queuesQuery.error}
			<ErrorDisplay
				error={queuesQuery.error}
				message="Error loading task queues"
			/>
		{:else if queueNames.length === 0}
			<div class="py-6 text-center text-muted-foreground">
				<Inbox class="mx-auto mb-2 h-8 w-8 opacity-50" />
				<p class="text-sm">No task queues</p>
			</div>
		{:else}
			<!-- Queue selector: every queue with backlog at a glance -->
			<div class="-mx-1 shrink-0 space-y-0.5">
				{#each queueSummaries as summary, i (summary.name)}
					<button
						type="button"
						class={cn(
							'flex w-full items-center gap-2 rounded-md px-1.5 py-1.5 text-left transition-colors',
							i === clampedIndex ? 'bg-accent' : 'hover:bg-accent/50'
						)}
						aria-current={i === clampedIndex ? 'true' : undefined}
						onclick={() => (queueIndex = i)}
					>
						<Layers class="size-3.5 shrink-0 text-muted-foreground" />
						<span class="min-w-0 flex-1 truncate font-mono text-xs font-medium">
							{summary.name}
						</span>
						{#if summary.pending}
							<Skeleton class="h-2.5 w-14" />
						{:else if summary.error}
							<span class="text-xs text-destructive">error</span>
						{:else if summary.backlog === 0}
							<span class="text-xs text-muted-foreground">idle</span>
						{:else}
							<span class="text-xs font-medium tabular-nums">
								{summary.backlog.toLocaleString()}
							</span>
							<span
								class="flex h-2 w-14 shrink-0 gap-px overflow-hidden rounded-[2px]"
							>
								{#each summary.segments as segment (segment.key)}
									<span
										class="h-full min-w-1"
										style="flex: {segment.count} 1 0%; background-color: {segment.color}"
									></span>
								{/each}
							</span>
						{/if}
					</button>
				{/each}
			</div>

			<div class="shrink-0 border-t"></div>

			{#if selected?.pending}
				<Skeleton class="h-5 w-24" />
				<Skeleton class="h-3 w-full" />
				<Skeleton class="h-3 w-32" />
			{:else if selected?.error}
				<p class="text-xs text-destructive">
					Error loading queue: {selected.error}
				</p>
			{:else if info}
				<p class="text-sm font-semibold">
					{backlog === 0 ? 'Idle' : `${backlog.toLocaleString()} queued`}
				</p>

				{#if segments.length > 0}
					<Tooltip.Provider delayDuration={150}>
						<div class="flex h-3 w-full gap-0.5">
							{#each segments as segment (segment.key)}
								<Tooltip.Root>
									<Tooltip.Trigger
										class="h-full min-w-2 rounded-[3px]"
										style="flex: {segment.count} 1 0%; background-color: {segment.color}"
										aria-label="{segment.label}: {segment.count}"
									/>
									<Tooltip.Content>
										{segment.label}: {segment.count.toLocaleString()}
									</Tooltip.Content>
								</Tooltip.Root>
							{/each}
						</div>
					</Tooltip.Provider>
				{:else}
					<div class="h-3 w-full rounded-[3px] bg-muted"></div>
				{/if}

				<!-- One line per state -->
				{#if segments.length > 0 || archivedCount > 0}
					<div class="space-y-1 text-xs">
						{#each segments as segment (segment.key)}
							{@const detail = details[segment.key]}
							<p class="flex items-start gap-1.5 text-muted-foreground">
								<span
									class="mt-0.5 size-2 shrink-0 rounded-[2px]"
									style="background-color: {segment.color}"
								></span>
								<span class="min-w-0">
									{segment.label}
									{#if segments.length > 1}
										<span class="font-medium text-foreground tabular-nums">
											{segment.count.toLocaleString()}
										</span>
									{/if}
									{#if detail}
										{#if singleType(detail, segment.count)}
											· <span class="font-medium text-foreground">
												{formatTaskType(detail.types[0].type)}
											</span>
										{:else}
											· {typeBreakdown(detail)}
											{#if segment.count > detail.sampled}
												(first {detail.sampled})
											{/if}
										{/if}
										{#if detail.first}
											{#if segment.key === 'scheduled'}
												· <span class="whitespace-nowrap">
													next {formatDate(detail.first.nextRunAt)}
												</span>
											{:else if segment.key === 'retry'}
												· <span class="whitespace-nowrap">
													attempt {Number(detail.first.retried)}/{Number(
														detail.first.maxRetries
													)}
												</span>
												{#if detail.first.lastErr}
													— <span
														class="text-destructive"
														title={detail.first.lastErr}
													>
														{truncate(detail.first.lastErr)}
													</span>
												{/if}
											{/if}
										{/if}
									{/if}
								</span>
							</p>
						{/each}
						{#if archivedCount > 0}
							{@const archivedDetail = details.archived}
							<p class="flex items-start gap-1.5 text-muted-foreground">
								<ArchiveX class="mt-0.5 size-3 shrink-0 text-destructive" />
								<span class="min-w-0">
									Archived
									<span class="font-medium text-foreground tabular-nums">
										{archivedCount.toLocaleString()}
									</span>
									{#if archivedDetail}
										{#if singleType(archivedDetail, archivedCount)}
											· <span class="font-medium text-foreground">
												{formatTaskType(archivedDetail.types[0].type)}
											</span>
										{:else}
											· {typeBreakdown(archivedDetail)}
										{/if}
										{#if archivedDetail.first?.lastErr}
											— <span
												class="text-destructive"
												title={archivedDetail.first.lastErr}
											>
												{truncate(archivedDetail.first.lastErr)}
											</span>
										{/if}
									{/if}
								</span>
							</p>
						{/if}
					</div>
				{/if}

				<!-- Recent completions -->
				<div
					class="mt-1 flex items-baseline justify-between gap-2 border-t pt-2"
				>
					<span class="text-xs font-medium">Recent</span>
					<span class="text-xs text-muted-foreground">
						{Number(info.totalProcessed).toLocaleString()} processed ·
						{#if Number(info.totalFailed) > 0}
							<span class="text-destructive">
								{Number(info.totalFailed).toLocaleString()} failed
							</span>
						{:else}
							{Number(info.totalFailed).toLocaleString()} failed
						{/if}
					</span>
				</div>
				<div class="min-h-0 flex-1 overflow-y-auto">
					{#if recentGroups.length === 0}
						<p class="py-2 text-xs text-muted-foreground">
							No completed tasks yet
						</p>
					{:else}
						<ul class="divide-y">
							{#each recentGroups as group (group.latest.id)}
								<li>
									<button
										type="button"
										class="-mx-1 flex w-[calc(100%+0.5rem)] items-center gap-2 rounded-md px-1 py-1.5 text-left transition-colors hover:bg-accent/50"
										title="View in task log"
										onclick={openInTaskLog}
									>
										<CircleCheck
											class="size-3.5 shrink-0"
											style="color: var(--chart-2)"
											aria-label="Completed"
										/>
										<span class="min-w-0 flex-1 truncate text-xs font-medium">
											{formatTaskType(group.taskType)}
											{#if group.count > 1}
												<span class="font-normal text-muted-foreground">
													×{group.count}
												</span>
											{/if}
										</span>
										<span class="shrink-0 text-xs text-muted-foreground">
											{formatDate(group.latest.completedAt)}
										</span>
									</button>
								</li>
							{/each}
						</ul>
					{/if}
				</div>
			{/if}
		{/if}
	</CardContent>
</Card>
