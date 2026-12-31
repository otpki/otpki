<script lang="ts">
	import { Copy } from '@lucide/svelte';
	import { toast } from 'svelte-sonner';

	import * as Popover from '#lib/components/shadcn/ui/popover';
	import { cn } from '#lib/utils/shadcn';

	interface Props {
		value: string;
		truncate?: boolean;
		truncateLength?: number;
	}

	let { value, truncate = true, truncateLength = 8 }: Props = $props();

	let copied = $state(false);
	let open = $state(false);
	let openTimeout: ReturnType<typeof setTimeout> | null = null;
	let closeTimeout: ReturnType<typeof setTimeout> | null = null;

	function copyToClipboard(event: MouseEvent) {
		event.stopPropagation();
		navigator.clipboard.writeText(value);
		toast.success('Copied to clipboard');
		copied = true;
		setTimeout(() => {
			copied = false;
		}, 2000);
	}

	function handleMouseEnter() {
		if (closeTimeout) {
			clearTimeout(closeTimeout);
			closeTimeout = null;
		}
		if (!openTimeout) {
			openTimeout = setTimeout(() => {
				open = true;
				openTimeout = null;
			}, 150);
		}
	}

	function handleMouseLeave() {
		if (openTimeout) {
			clearTimeout(openTimeout);
			openTimeout = null;
		}
		if (!closeTimeout) {
			closeTimeout = setTimeout(() => {
				open = false;
				closeTimeout = null;
			}, 150);
		}
	}

	const displayValue = $derived(
		truncate ? `${value.slice(0, truncateLength)}...` : value
	);
</script>

<span class="inline-flex items-center gap-1 font-mono text-xs">
	<Popover.Root {open} onOpenChange={(v) => (open = v)}>
		<Popover.Trigger
			class="cursor-pointer hover:underline"
			onmouseenter={handleMouseEnter}
			onmouseleave={handleMouseLeave}
			title={value}
		>
			{displayValue}
		</Popover.Trigger>
		<Popover.Content class="w-auto p-2">
			<div class="flex items-center gap-2">
				<span class="font-mono text-sm">{value}</span>
			</div>
		</Popover.Content>
	</Popover.Root>
	<button
		type="button"
		onclick={copyToClipboard}
		title="Copy to clipboard"
		aria-label="Copy to clipboard"
		class="cursor-pointer text-muted-foreground transition-colors hover:text-foreground"
	>
		<Copy class={cn('h-3 w-3', copied && 'text-green-500')} />
	</button>
</span>
