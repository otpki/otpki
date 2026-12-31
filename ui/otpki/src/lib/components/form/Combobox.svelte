<script lang="ts">
	import CheckIcon from '@lucide/svelte/icons/check';
	import ChevronsUpDownIcon from '@lucide/svelte/icons/chevrons-up-down';
	import { type Snippet, tick } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';

	import { Button } from '#lib/components/shadcn/ui/button';
	import * as Command from '#lib/components/shadcn/ui/command';
	import * as Popover from '#lib/components/shadcn/ui/popover';
	import * as Tooltip from '#lib/components/shadcn/ui/tooltip';
	import { cn } from '#lib/utils/shadcn';

	import CommandInput from './CommandInput.svelte';

	export type ComboboxOption = {
		value: string;
		label?: string;
		description?: string;
	};

	interface Props {
		options?: ComboboxOption[];
		selectHelpText?: string;
		searchHelpText?: string;
		emptyHelpText?: string;
		triggerBtn?: Snippet<
			[
				{
					selected: ComboboxOption | ComboboxOption[] | undefined;
					selectHelpText: string;
					searchHelpText: string;
					emptyHelpText: string;
				}
			]
		> | null;
		onSelectItem?(value: string | string[], label?: string): void;
		onDeselectItem?(value: string | string[] | undefined): void;
		multiple?: boolean;
		value?: string | string[];
		disabled?: boolean;
	}

	let {
		options = [],
		selectHelpText = 'Select an item...',
		searchHelpText = 'Search for an item...',
		emptyHelpText = 'No items found.',
		triggerBtn = null,
		onSelectItem = undefined,
		onDeselectItem = undefined,
		multiple = false,
		value: externalValue = '',
		disabled = false
	}: Props = $props();

	let open = $state(false);
	let value = $derived(externalValue || (multiple ? [] : undefined));
	let triggerRef = $state<HTMLButtonElement>(null!);
	// eslint-disable-next-line svelte/no-unnecessary-state-wrap
	let overflowingItems = $state<SvelteSet<string>>(new SvelteSet());

	// Initialize value from external prop
	const selected = $derived(
		multiple
			? options.filter((f) => (value as string[]).includes(f.value))
			: options.find((f) => f.value === value) ||
					(typeof value === 'string' && value
						? { value, label: value }
						: undefined)
	);

	// We want to refocus the trigger button when the user selects
	// an item from the list so users can continue navigating the
	// rest of the form with the keyboard.
	function closeAndFocusTrigger() {
		open = false;
		tick().then(() => {
			if (triggerRef) triggerRef.focus();
		});
	}

	// Check if element is overflowing
	function checkOverflow(node: HTMLElement, value: string) {
		const check = () => {
			if (node.scrollWidth > node.clientWidth) {
				overflowingItems = new SvelteSet([...overflowingItems, value]);
			} else {
				const newSet = new SvelteSet(overflowingItems);
				newSet.delete(value);
				overflowingItems = newSet;
			}
		};

		// Check initially and on resize
		check();
		const resizeObserver = new ResizeObserver(check);
		resizeObserver.observe(node);

		return {
			destroy() {
				resizeObserver.disconnect();
			}
		};
	}
</script>

<Popover.Root bind:open>
	<Popover.Trigger
		bind:ref={triggerRef}
		class={cn(
			'w-full justify-between text-muted-foreground',
			disabled && 'cursor-not-allowed opacity-60'
		)}
		{disabled}
	>
		{#if triggerBtn}
			{@render triggerBtn({
				selected,
				selectHelpText,
				searchHelpText,
				emptyHelpText
			})}
		{:else}
			<Button
				variant="outline"
				class={cn(
					'w-full justify-between',
					disabled && 'cursor-not-allowed opacity-60'
				)}
				role="combobox"
				aria-expanded={open}
				{disabled}
			>
				{#if multiple && Array.isArray(selected) && selected.length > 0}
					<span class="truncate text-foreground">
						{selected.map((s) => s.label || s.value).join(', ')}
					</span>
				{:else if !multiple && !Array.isArray(selected) && selected}
					<span class="truncate">
						{selected.label || selected.value || value || selectHelpText}
					</span>
				{:else}
					<span class="truncate">{selectHelpText}</span>
				{/if}
				<ChevronsUpDownIcon class="ml-2 size-4 shrink-0 opacity-50" />
			</Button>
		{/if}
	</Popover.Trigger>
	<Popover.Content align="center">
		<Command.Root>
			<CommandInput
				placeholder={searchHelpText}
				class={cn(
					'flex h-9 w-full min-w-0 rounded-md border border-input',
					'bg-background px-3 py-1 text-base shadow-xs ring-offset-background',
					'transition-[color,box-shadow] outline-none selection:bg-primary',
					'selection:text-primary-foreground placeholder:text-muted-foreground disabled:cursor-not-allowed',
					'focus-visible:border-ring focus-visible:ring-[3px] disabled:opacity-50 md:text-sm dark:bg-input/30',
					'focus-visible:ring-ring/50 aria-invalid:border-destructive aria-invalid:ring-destructive/20',
					'pl-8 dark:aria-invalid:ring-destructive/40'
				)}
			/>
			<Command.List>
				<Command.Empty>{emptyHelpText}</Command.Empty>
				<Command.Group>
					{#each options as opt, i (i)}
						<Command.Item
							value={opt.value}
							onSelect={() => {
								if (multiple) {
									const currentValues = value as string[];
									if (currentValues.includes(opt.value)) {
										// ON DESELECT
										value = currentValues.filter((v) => v !== opt.value);
										onDeselectItem?.(value);
									} else {
										// ON SELECT
										value = [...currentValues, opt.value];
										onSelectItem?.(value, opt.label);
									}
								} else {
									if (value === opt.value) {
										// ON DESELECT
										value = undefined;
										onDeselectItem?.(value);
									} else {
										// ON SELECT
										value = opt.value;
										onSelectItem?.(value, opt.label);
									}
									closeAndFocusTrigger();
								}
							}}
							class="flex items-center"
						>
							<CheckIcon
								class={cn(
									'mr-2 size-4 shrink-0',
									multiple
										? !(value as string[]).includes(opt.value) &&
												'text-transparent'
										: value !== opt.value && 'text-transparent'
								)}
							/>
							{#if overflowingItems.has(opt.value)}
								<Tooltip.Root delayDuration={500}>
									<Tooltip.Trigger>
										{#snippet child({ props })}
											<div
												{...props}
												class="flex-1 truncate"
												use:checkOverflow={opt.value}
											>
												<span class="truncate">{opt.label || opt.value}</span>
												{#if opt.description}
													<span
														class="ml-2 truncate text-xs text-muted-foreground"
														>{opt.description}</span
													>
												{/if}
											</div>
										{/snippet}
									</Tooltip.Trigger>
									<Tooltip.Content
										side="right"
										class="max-w-sm border border-border bg-popover text-popover-foreground shadow-md"
										arrowClasses="bg-popover border-l border-t border-border shadow-md"
									>
										<div>
											<div class="font-medium">{opt.label || opt.value}</div>
											{#if opt.description}
												<div class="mt-1 text-xs text-muted-foreground">
													{opt.description}
												</div>
											{/if}
										</div>
									</Tooltip.Content>
								</Tooltip.Root>
							{:else}
								<div class="flex-1 truncate" use:checkOverflow={opt.value}>
									<span class="truncate">{opt.label || opt.value}</span>
									{#if opt.description}
										<span class="ml-2 truncate text-xs text-muted-foreground"
											>{opt.description}</span
										>
									{/if}
								</div>
							{/if}
						</Command.Item>
					{/each}
				</Command.Group>
			</Command.List>
		</Command.Root>
	</Popover.Content>
</Popover.Root>
