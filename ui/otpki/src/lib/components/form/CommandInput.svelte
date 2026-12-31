<script lang="ts">
	import SearchIcon from '@lucide/svelte/icons/search';
	import { Command as CommandPrimitive } from 'bits-ui';

	import { cn } from '#lib/utils/shadcn';

	let {
		ref = $bindable(null),
		class: className,
		value = $bindable(''),
		disabled = false,
		...restProps
	}: CommandPrimitive.InputProps & { disabled?: boolean } = $props();
</script>

<div class="w-full" data-slot="command-input-wrapper">
	<div class="border-b p-3">
		<div class="relative">
			<SearchIcon
				class={cn(
					'absolute top-2.5 left-2 h-4 w-4 text-muted-foreground',
					disabled && 'opacity-50'
				)}
			/>
			<CommandPrimitive.Input
				data-slot="command-input"
				class={cn(
					'pl-8',
					disabled && 'cursor-not-allowed bg-muted/50 opacity-60',
					className
				)}
				bind:ref
				{...restProps}
				bind:value
				{disabled}
			/>
		</div>
	</div>
</div>
