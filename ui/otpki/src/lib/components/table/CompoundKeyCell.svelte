<script lang="ts">
	import CheckIcon from '@lucide/svelte/icons/check';
	import CopyIcon from '@lucide/svelte/icons/copy';
	import { toast } from 'svelte-sonner';

	import * as Tooltip from '#lib/components/shadcn/ui/tooltip';
	import { cn } from '#lib/utils/shadcn';

	interface Props {
		id: unknown;
		name: unknown;
	}

	let { id, name }: Props = $props();

	const idStr = $derived(id === null || id === undefined ? '' : String(id));
	const nameStr = $derived(
		name === null || name === undefined || name === '' ? '' : String(name)
	);

	let copied = $state(false);
	let resetTimer: ReturnType<typeof setTimeout> | undefined;

	async function copyId(event: MouseEvent | KeyboardEvent) {
		event.stopPropagation();
		event.preventDefault();
		if (!idStr) return;
		try {
			await navigator.clipboard.writeText(idStr);
			copied = true;
			toast.success('Copied', { description: idStr });
			clearTimeout(resetTimer);
			resetTimer = setTimeout(() => (copied = false), 1000);
		} catch {
			toast.error('Failed to copy ID');
		}
	}
</script>

<div class="flex max-w-full min-w-0 flex-col gap-0.5 text-left leading-tight">
	{#if nameStr}
		<span class="truncate text-sm font-medium text-foreground" title={nameStr}>
			{nameStr}
		</span>
	{:else}
		<span class="truncate text-sm text-muted-foreground italic">Unnamed</span>
	{/if}

	{#if idStr}
		<Tooltip.Provider delayDuration={200}>
			<Tooltip.Root>
				<Tooltip.Trigger>
					{#snippet child({ props })}
						<button
							{...props}
							type="button"
							aria-label={copied ? 'Copied' : `Copy ID ${idStr}`}
							onclick={copyId}
							class={cn(
								'group/id -ml-1 inline-flex w-fit max-w-full items-center gap-1',
								'rounded px-1 py-px',
								'font-mono text-[11px] tracking-tight text-muted-foreground/70',
								'transition-colors select-none',
								'hover:bg-foreground/4 hover:text-foreground',
								'focus-visible:bg-foreground/4 focus-visible:text-foreground focus-visible:outline-none',
								copied && 'text-emerald-500 hover:text-emerald-500'
							)}
						>
							<span class="truncate">{idStr}</span>
							{#if copied}
								<CheckIcon class="h-2.5 w-2.5 shrink-0" />
							{:else}
								<CopyIcon
									class="h-2.5 w-2.5 shrink-0 opacity-0 transition-opacity group-hover/id:opacity-100 group-focus-visible/id:opacity-100"
								/>
							{/if}
						</button>
					{/snippet}
				</Tooltip.Trigger>
				<Tooltip.Content side="bottom" align="start" class="max-w-md">
					<div class="flex flex-col gap-0.5">
						<span class="text-[10px] tracking-wider uppercase opacity-70">
							{copied ? 'Copied' : 'Click to copy'}
						</span>
						<span class="font-mono text-xs break-all">{idStr}</span>
					</div>
				</Tooltip.Content>
			</Tooltip.Root>
		</Tooltip.Provider>
	{/if}
</div>
