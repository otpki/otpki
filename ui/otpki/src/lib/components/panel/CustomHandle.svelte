<script lang="ts">
	import GripVerticalIcon from '@lucide/svelte/icons/grip-vertical';
	import * as ResizablePrimitive from 'paneforge';
	import type { Snippet } from 'svelte';

	import { cn, type WithoutChildrenOrChild } from '#lib/utils/shadcn';

	let {
		ref = $bindable(null),
		class: className,
		withHandle = false,
		customHandle,
		side = 'right',
		...restProps
	}: WithoutChildrenOrChild<ResizablePrimitive.PaneResizerProps> & {
		withHandle?: boolean;
		customHandle?: Snippet;
		side?: 'left' | 'right' | 'top' | 'bottom';
	} = $props();

	const defaultOrient = $derived(
		{ left: '', right: '', top: 'rotate-90', bottom: 'rotate-90' }?.[side] || ''
	);
	const customRot = $derived(
		{ left: '-rotate-90', right: 'rotate-90', top: '', bottom: '' }?.[side] ||
			''
	);
	const cursorClass = $derived(
		side === 'left' || side === 'right'
			? 'cursor-ew-resize'
			: 'cursor-ns-resize'
	);
</script>

<ResizablePrimitive.PaneResizer
	bind:ref
	data-slot="resizable-handle"
	class={cn(
		customHandle ? 'items-end' : 'items-center',
		'relative flex w-px justify-center bg-border after:absolute after:inset-y-0 after:left-1/2 after:w-1 after:-translate-x-1/2 focus-visible:ring-1 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:outline-hidden data-[direction=vertical]:h-px data-[direction=vertical]:w-full data-[direction=vertical]:after:left-0 data-[direction=vertical]:after:h-1 data-[direction=vertical]:after:w-full data-[direction=vertical]:after:translate-x-0 data-[direction=vertical]:after:-translate-y-1/2',
		cursorClass,
		className
	)}
	{...restProps}
>
	{#if customHandle}
		<div class={cn(customRot)}>
			{@render customHandle()}
		</div>
	{:else if withHandle}
		<div
			class={cn(
				'z-10 flex h-4 w-3 items-center justify-center rounded-xs border bg-border',
				defaultOrient
			)}
		>
			<GripVerticalIcon id="grip" class="align-center size-2.5" />
		</div>
	{/if}
</ResizablePrimitive.PaneResizer>
