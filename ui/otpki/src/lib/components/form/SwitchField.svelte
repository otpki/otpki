<script lang="ts">
	import { CircleAlert } from '@lucide/svelte';
	import { onMount } from 'svelte';

	import * as ToggleGroupPrimitive from '#lib/components/shadcn/ui/toggle-group';
	import { cn } from '#lib/utils/shadcn';

	interface Option {
		label: string;
		value: string;
		description?: string;
	}

	interface Props {
		value?: string;
		onchange?: (value: string) => void;
		options: Option[];
		id?: string;
		disabled?: boolean;
		required?: boolean;
		class?: string;
		label?: string;
		fieldError?: string;
		variant?: 'default' | 'outline';
		size?: 'default' | 'sm' | 'lg';
	}

	let {
		value = $bindable(),
		onchange,
		options = [],
		id,
		disabled = false,
		required = false,
		class: className,
		label,
		fieldError,
		variant = 'outline',
		size = 'default'
	}: Props = $props();

	// Set default value to first option if not provided
	onMount(() => {
		if (!value && options.length > 0) {
			value = options[0].value;
			onchange?.(options[0].value);
		}
	});

	function getValue() {
		return value || options[0]?.value || '';
	}

	function setValue(newValue: string | undefined) {
		// Only allow setting if there's an actual value - prevent deselection
		if (newValue && newValue !== value) {
			value = newValue;
			onchange?.(value || '');
		}
		// If newValue is undefined, do nothing - keep current value
	}

	function formatLabel(label: string): string {
		return label.replace(/_/g, ' ');
	}
</script>

<div class={cn('w-full', className)}>
	{#if label}
		<div class="mb-2">
			<div class="flex items-center gap-2">
				<label for={id} class="text-sm font-medium text-foreground">
					{label}
				</label>
			</div>
		</div>
	{/if}

	<div>
		<ToggleGroupPrimitive.Root
			type="single"
			bind:value={getValue, setValue}
			{disabled}
			aria-required={required}
			class={cn(
				'inline-flex h-10 w-full items-center justify-center divide-x divide-border/50 rounded-md bg-muted p-1 text-muted-foreground',
				disabled && 'opacity-50'
			)}
		>
			{#each options as option, i (i)}
				<ToggleGroupPrimitive.Item
					value={option.value}
					aria-label={option.label}
					{variant}
					{size}
					{disabled}
					class={cn(
						'relative inline-flex items-center justify-center px-3 py-1.5 text-sm font-medium whitespace-nowrap ring-offset-background transition-all focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:outline-none disabled:pointer-events-none disabled:opacity-50',
						'hover:bg-muted-foreground/10 hover:text-foreground',
						'data-[state=on]:bg-background data-[state=on]:text-foreground data-[state=on]:shadow-sm data-[state=on]:hover:bg-background',
						i === 0 && 'rounded-l-sm',
						i === options.length - 1 && 'rounded-r-sm',
						option.description && 'h-auto flex-col items-start py-2'
					)}
				>
					<span class={cn(option.description && 'font-medium')}>
						{formatLabel(option.label)}
					</span>
					{#if option.description}
						<span class="mt-1 text-xs text-muted-foreground">
							{option.description}
						</span>
					{/if}
				</ToggleGroupPrimitive.Item>
			{/each}
		</ToggleGroupPrimitive.Root>
	</div>
	{#if fieldError}
		<div class="mt-3 px-4">
			<div class="flex items-center gap-1.5 text-sm text-destructive">
				<CircleAlert class="h-4 w-4" />
				<span>{fieldError}</span>
			</div>
		</div>
	{/if}
</div>
