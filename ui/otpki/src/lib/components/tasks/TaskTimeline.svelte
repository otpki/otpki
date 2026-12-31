<script lang="ts">
	import {
		type Timestamp,
		timestampDate,
		timestampMs
	} from '@bufbuild/protobuf/wkt';
	import {
		ArchiveX,
		CalendarClock,
		CircleCheck,
		CircleDashed,
		Clock,
		Layers,
		LoaderCircle,
		RotateCw
	} from '@lucide/svelte';
	import type { Component } from 'svelte';
	import { SvelteDate } from 'svelte/reactivity';

	import * as Tooltip from '#lib/components/shadcn/ui/tooltip';
	import { cn, formatDate, formatRelativeTime } from '#lib/utils';
	import {
		type TaskLogEntry,
		TaskState
	} from '#proto/otpki/common/core/task_log/v1/task_log_pb';

	let {
		entries,
		selectedId,
		onSelect
	}: {
		entries: TaskLogEntry[];
		selectedId?: string;
		onSelect?: (entry: TaskLogEntry) => void;
	} = $props();

	interface StateMeta {
		label: string;
		icon: Component;
		// node + label color, drawn from the dashboard chart palette
		color: string;
		pulse?: boolean;
	}

	const stateMeta: Record<TaskState, StateMeta> = {
		[TaskState.UNSPECIFIED]: {
			label: 'Unknown',
			icon: CircleDashed,
			color: 'var(--muted-foreground)'
		},
		[TaskState.ACTIVE]: {
			label: 'Active',
			icon: LoaderCircle,
			color: 'var(--chart-1)',
			pulse: true
		},
		[TaskState.PENDING]: {
			label: 'Pending',
			icon: Clock,
			color: 'var(--chart-4)'
		},
		[TaskState.SCHEDULED]: {
			label: 'Scheduled',
			icon: CalendarClock,
			color: 'var(--chart-2)'
		},
		[TaskState.RETRY]: {
			label: 'Retry',
			icon: RotateCw,
			color: 'var(--chart-3)'
		},
		[TaskState.ARCHIVED]: {
			label: 'Archived',
			icon: ArchiveX,
			color: 'var(--chart-5)'
		},
		[TaskState.COMPLETED]: {
			label: 'Completed',
			icon: CircleCheck,
			color: 'var(--color-emerald-500)'
		}
	};

	const formatTaskType = (taskType: string) =>
		taskType.replace('TASK_TYPE_', '').replaceAll('_', ' ').toLowerCase();

	// When the log row last changed - the anchor every entry shares regardless
	// of state, matching the query's updated_at ordering
	const anchorTs = (entry: TaskLogEntry): Timestamp | undefined =>
		entry.updatedAt ?? entry.completedAt ?? entry.nextRunAt ?? entry.createdAt;

	// The timestamp that best describes the node's place in the lifecycle:
	// past for finished work, the upcoming run for waiting work
	const displayTs = (entry: TaskLogEntry): Timestamp | undefined => {
		const terminal =
			entry.state === TaskState.COMPLETED || entry.state === TaskState.ARCHIVED;
		if (terminal && entry.completedAt) return entry.completedAt;
		if (!terminal && entry.nextRunAt) return entry.nextRunAt;
		return anchorTs(entry);
	};

	const sameDay = (a: Date, b: Date) =>
		a.getFullYear() === b.getFullYear() &&
		a.getMonth() === b.getMonth() &&
		a.getDate() === b.getDate();

	function dayLabel(date: Date): string {
		const now = new SvelteDate();
		if (sameDay(date, now)) return 'Today';
		const yesterday = new SvelteDate(
			now.getFullYear(),
			now.getMonth(),
			now.getDate() - 1
		);
		if (sameDay(date, yesterday)) return 'Yesterday';
		return date.toLocaleDateString('en-US', {
			weekday: 'long',
			month: 'short',
			day: 'numeric',
			...(date.getFullYear() === now.getFullYear() ? {} : { year: 'numeric' })
		});
	}

	interface DayGroup {
		key: string;
		label: string;
		entries: TaskLogEntry[];
	}

	const groups = $derived.by<DayGroup[]>(() => {
		const out: DayGroup[] = [];
		for (const entry of entries) {
			const ts = anchorTs(entry);
			const date = ts ? timestampDate(ts) : undefined;
			const key = date ? date.toDateString() : 'unknown';
			const last = out.at(-1);
			if (last && last.key === key) {
				last.entries.push(entry);
			} else {
				out.push({
					key,
					label: date ? dayLabel(date) : 'Undated',
					entries: [entry]
				});
			}
		}
		return out;
	});

	const isFuture = (ts?: Timestamp) => !!ts && timestampMs(ts) > Date.now();
</script>

{#snippet nodeIcon(entry: TaskLogEntry)}
	{@const meta = stateMeta[entry.state] ?? stateMeta[TaskState.UNSPECIFIED]}
	<span class="relative flex size-5 shrink-0 items-center justify-center">
		{#if meta.pulse}
			<span
				class="absolute inset-0 animate-ping rounded-full opacity-40"
				style="background-color: {meta.color}"
			></span>
		{/if}
		<span
			class="relative flex size-5 items-center justify-center rounded-full ring-2 ring-background"
			style="background-color: color-mix(in oklab, {meta.color} 20%, transparent); color: {meta.color}"
		>
			<meta.icon class="size-3" strokeWidth={2.5} />
		</span>
	</span>
{/snippet}

{#each groups as group (group.key)}
	<section class="relative">
		<h3
			class="sticky top-0 z-10 -ml-1 inline-flex items-center gap-2 bg-background/95 py-1.5 pr-3 text-xs font-semibold tracking-wide text-muted-foreground uppercase backdrop-blur-sm"
		>
			{group.label}
			<span class="font-normal text-muted-foreground/70">
				· {group.entries.length}
			</span>
		</h3>
		<ol class="relative ml-2.5">
			<!-- rail -->
			<div
				aria-hidden="true"
				class="absolute top-0 bottom-4 left-[9px] w-px bg-border"
			></div>
			{#each group.entries as entry (entry.id)}
				{@const meta =
					stateMeta[entry.state] ?? stateMeta[TaskState.UNSPECIFIED]}
				{@const ts = displayTs(entry)}
				{@const upcoming = isFuture(entry.nextRunAt) && ts === entry.nextRunAt}
				<li class="relative py-1.5 pl-8">
					<span class="absolute top-3 left-0">{@render nodeIcon(entry)}</span>
					<button
						type="button"
						onclick={() => onSelect?.(entry)}
						class={cn(
							'block w-full rounded-lg border bg-card p-3 text-left shadow-xs transition-colors',
							'hover:border-foreground/25 hover:bg-accent/40',
							selectedId === entry.id && 'border-primary/50 bg-accent/40'
						)}
					>
						<div class="flex items-baseline justify-between gap-3">
							<span class="truncate text-sm font-medium capitalize">
								{formatTaskType(entry.taskType)}
							</span>
							{#if ts}
								<Tooltip.Root>
									<Tooltip.Trigger class="shrink-0 cursor-default">
										<time
											class={cn(
												'text-xs whitespace-nowrap',
												upcoming ? 'font-medium' : 'text-muted-foreground'
											)}
											style:color={upcoming ? meta.color : undefined}
										>
											{formatRelativeTime(ts)}
										</time>
									</Tooltip.Trigger>
									<Tooltip.Content>{formatDate(ts)}</Tooltip.Content>
								</Tooltip.Root>
							{/if}
						</div>
						<div class="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1">
							<span
								class="inline-flex items-center gap-1 text-xs font-medium"
								style="color: {meta.color}"
							>
								<meta.icon class="size-3" />
								{meta.label}
							</span>
							<span
								class="inline-flex items-center gap-1 text-xs text-muted-foreground"
							>
								<Layers class="size-3" />
								{entry.queue}
							</span>
							{#if entry.retried > 0}
								<span
									class="inline-flex items-center gap-1 text-xs text-muted-foreground"
								>
									<RotateCw class="size-3" />
									{entry.retried}{entry.maxRetries > 0
										? `/${entry.maxRetries}`
										: ''} retries
								</span>
							{/if}
						</div>
						{#if entry.lastErr}
							<p
								class="mt-1.5 line-clamp-2 font-mono text-xs break-all text-destructive/90"
							>
								{entry.lastErr}
							</p>
						{/if}
					</button>
				</li>
			{/each}
		</ol>
	</section>
{/each}
