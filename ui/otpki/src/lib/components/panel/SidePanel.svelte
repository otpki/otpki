<script lang="ts">
	import { X } from '@lucide/svelte';
	import { flushSync } from 'svelte';

	import { Button } from '#lib/components/shadcn/ui/button';
	import {
		ResizablePane,
		ResizablePaneGroup
	} from '#lib/components/shadcn/ui/resizable';
	import { cn } from '#lib/utils/shadcn';

	import ScrollArea from '../shadcn/ui/scroll-area/scroll-area.svelte';
	import CustomHandle from './CustomHandle.svelte';

	type SidePanelProps = {
		isOpen?: boolean;
		onClose?: () => void;
		onOpenChange?: (open: boolean) => void;
		defaultSize?: number;
		minSize?: number;
		maxSize?: number;
		collapsedSize?: number;
		collapsible?: boolean;
		side?: 'left' | 'right' | 'top' | 'bottom';
		class?: string;
		contentClass?: string;
		showHandle?: boolean;
		alwaysShowHandle?: boolean;
		panelScrollable?: boolean;
		children?: import('svelte').Snippet;
		panel?: import('svelte').Snippet;
		customHandle?: import('svelte').Snippet;
		onDragStart?: () => void;
		onDragEnd?: (size: number[]) => void;
		onResize?: (size: number[]) => void;
		onCollapsed?: () => void;
	};

	let {
		isOpen = $bindable(false),
		onClose,
		onOpenChange,
		defaultSize = 50,
		minSize = 20,
		maxSize = 80,
		collapsedSize = 0,
		collapsible = true,
		side = 'right',
		class: className,
		contentClass,
		showHandle = $bindable(false),
		alwaysShowHandle = false,
		panelScrollable = true,
		children,
		panel,
		customHandle,
		onDragStart,
		onDragEnd,
		onResize,
		onCollapsed = () => (isOpen = false),
		...restProps
	}: SidePanelProps = $props();

	let isDragging = $state(false);
	let currentSize = $state<number[]>([]);
	let isCollapsed = $derived(
		currentSize.length > 0 ? currentSize[currentSize.length - 1] === 0 : false
	);
	const direction = $derived(
		side === 'top' || side === 'bottom' ? 'vertical' : 'horizontal'
	);
	const isHorizontal = $derived(direction === 'horizontal');
	const isVertical = $derived(direction === 'vertical');
	const isLeftOrTop = $derived(side === 'left' || side === 'top');
	const isRightOrBottom = $derived(side === 'right' || side === 'bottom');

	const handleClose = () => {
		isOpen = false;
		onClose?.();
		onOpenChange?.(false);
	};

	const handleDraggingChange = (dragging: boolean) => {
		isDragging = dragging;
		if (dragging) {
			onDragStart?.();
			if (!isOpen) {
				isOpen = true;
			}
		} else {
			onDragEnd?.(currentSize);
			if (isCollapsed) {
				onCollapsed?.();
			}
		}
	};

	const handleResize = (sizes: number[]) => {
		currentSize = sizes;
		onResize?.(sizes);
	};

	const preMountPane = () => {
		if (!isOpen) {
			flushSync(() => {
				isOpen = true;
			});
		}
	};

	$effect(() => {
		if (!isOpen && !alwaysShowHandle) {
			showHandle = false;
		}
	});
</script>

{#snippet panelContent()}
	{#if collapsible}
		<Button
			variant="ghost"
			size="icon"
			class="absolute top-2 right-2 z-10"
			onclick={handleClose}
		>
			<X class="h-4 w-4" />
		</Button>
	{/if}
	{@render panel?.()}
{/snippet}

<ResizablePaneGroup
	{direction}
	onLayoutChange={handleResize}
	class={cn('relative h-full', className)}
	{...restProps}
>
	{#if isLeftOrTop && isOpen}
		<ResizablePane
			{defaultSize}
			{minSize}
			{maxSize}
			{collapsedSize}
			{collapsible}
			order={1}
			class={cn('relative', isHorizontal && 'h-full', isVertical && 'w-full')}
		>
			{#if panelScrollable}
				<ScrollArea
					class={cn('h-full overflow-auto bg-background', contentClass)}
				>
					{@render panelContent()}
				</ScrollArea>
			{:else}
				<div
					class={cn(
						'relative h-full w-full overflow-hidden bg-background',
						contentClass
					)}
				>
					{@render panelContent()}
				</div>
			{/if}
		</ResizablePane>
	{/if}

	{#if isLeftOrTop && (isOpen || alwaysShowHandle)}
		<div onpointerdowncapture={preMountPane}>
			<CustomHandle
				withHandle={showHandle}
				{customHandle}
				{side}
				onDraggingChange={handleDraggingChange}
				class={cn(
					'mt-0 ml-0',
					'transition-colors',
					isDragging && 'bg-primary/20'
				)}
			/>
		</div>
	{/if}

	<ResizablePane
		defaultSize={100}
		order={2}
		class={cn(isHorizontal && 'h-full', isVertical && 'w-full')}
	>
		{@render children?.()}
	</ResizablePane>

	{#if isRightOrBottom && (isOpen || alwaysShowHandle)}
		<div onpointerdowncapture={preMountPane}>
			<CustomHandle
				withHandle={showHandle}
				{customHandle}
				{side}
				onDraggingChange={handleDraggingChange}
				class={cn(
					'transition-colors',
					isHorizontal && 'h-full',
					isVertical && 'w-full',
					isDragging && 'bg-primary/20',
					'mt-0 ml-0'
				)}
			/>
		</div>
	{/if}

	{#if isRightOrBottom && isOpen}
		<ResizablePane
			{defaultSize}
			{minSize}
			{maxSize}
			{collapsedSize}
			{collapsible}
			order={3}
			class={cn(
				'relative ',
				!isDragging && 'transition-flex overflow-hidden duration-300',
				isHorizontal && 'h-full',
				isVertical && 'w-full'
			)}
		>
			{#if panelScrollable}
				<ScrollArea class={cn('h-full w-full bg-background', contentClass)}>
					{@render panelContent()}
				</ScrollArea>
			{:else}
				<div
					class={cn(
						'relative h-full w-full overflow-hidden bg-background',
						contentClass
					)}
				>
					{@render panelContent()}
				</div>
			{/if}
		</ResizablePane>
	{/if}
</ResizablePaneGroup>
