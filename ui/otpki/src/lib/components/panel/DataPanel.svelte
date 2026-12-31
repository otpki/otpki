<script lang="ts">
	import type { Snippet } from 'svelte';

	import SidePanel from './SidePanel.svelte';

	type DataPanelProps = {
		isOpen?: boolean;
		onClose?: () => void;
		onOpenChange?: (open: boolean) => void;
		defaultSize?: number;
		minSize?: number;
		maxSize?: number;
		side?: 'left' | 'right' | 'top' | 'bottom';
		class?: string;
		contentClass?: string;
		showHandle?: boolean;
		alwaysShowHandle?: boolean;
		collapsible?: boolean;
		panelScrollable?: boolean;
		children?: Snippet;
		panel?: Snippet;
		customHandle?: Snippet;
	};

	let {
		isOpen = $bindable(false),
		onClose,
		onOpenChange,
		defaultSize = 40,
		minSize = 30,
		maxSize = 70,
		side = 'right',
		class: className,
		contentClass,
		showHandle = true,
		alwaysShowHandle = false,
		collapsible = true,
		panelScrollable = true,
		children,
		panel,
		customHandle,
		...restProps
	}: DataPanelProps = $props();
</script>

<SidePanel
	bind:isOpen
	{onClose}
	{onOpenChange}
	{defaultSize}
	{minSize}
	{maxSize}
	{side}
	class={className}
	{contentClass}
	{showHandle}
	{alwaysShowHandle}
	{collapsible}
	{panelScrollable}
	{customHandle}
	{...restProps}
>
	<!-- eslint-disable-next-line svelte/no-useless-children-snippet -->
	{#snippet children()}
		{@render children?.()}
	{/snippet}

	{#snippet panel()}
		{@render panel?.()}
	{/snippet}
</SidePanel>
