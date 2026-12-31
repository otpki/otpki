<script lang="ts">
	import { CircleAlert, Clock, ClockPlus, X } from '@lucide/svelte';

	import {
		parseComplexDuration,
		parseDurationToSeconds
	} from '#lib/utils/duration';
	import { cn } from '#lib/utils/shadcn';

	import Button from '../shadcn/ui/button/button.svelte';
	import { Input } from '../shadcn/ui/input';
	import * as Popover from '../shadcn/ui/popover';

	interface QuickAction {
		label: string;
		time: string;
	}

	interface Props {
		value?: string | null;
		onchange?: (value: string) => void;
		id?: string;
		placeholder?: string;
		disabled?: boolean;
		required?: boolean;
		class?: string;
		label?: string;
		description?: string;
		fieldError?: string;
		quickActions?: QuickAction[];
		referenceDate?: Date | null;
	}

	let {
		value = $bindable(),
		onchange,
		id,
		placeholder = 'Enter duration',
		disabled = false,
		required = false,
		class: className,
		label,
		description,
		fieldError,
		quickActions = [],
		referenceDate = null
	}: Props = $props();

	let open = $state(false);

	// Internal state
	let textInput = $state('');

	// Time picker state
	let pickerYears = $state(0);
	let pickerMonths = $state(0);
	let pickerDays = $state(0);
	let pickerHours = $state(0);
	let pickerMinutes = $state(0);
	let pickerSeconds = $state(0);
	let isZeroed = $derived(!value || value === '0s' || value === '');

	// Calc offset from reference date
	const resolvedDate = $derived.by(() => {
		if (!value || !referenceDate) return null;

		// Parse the duration string (ie: "3600s" -> 3600)
		const totalSeconds = parseDurationToSeconds(value);
		return new Date(referenceDate.getTime() + totalSeconds * 1000);
	});

	// Convert duration string to display string
	function durationToString(duration: string | null | undefined): string {
		if (!duration) return '';

		const totalSeconds = parseDurationToSeconds(duration);
		if (totalSeconds === 0) return '0s';

		// Calculate time units
		const years = Math.floor(totalSeconds / 31536000);
		let remaining = totalSeconds % 31536000;

		const months = Math.floor(remaining / 2592000);
		remaining = remaining % 2592000;

		const days = Math.floor(remaining / 86400);
		const hours = Math.floor((remaining % 86400) / 3600);
		const minutes = Math.floor((remaining % 3600) / 60);
		const seconds = remaining % 60;

		// Format display
		const parts = [];
		if (years > 0) parts.push(`${years}y`);
		if (months > 0) parts.push(`${months}mo`);
		if (days > 0) parts.push(`${days}d`);
		if (hours > 0) parts.push(`${hours}h`);
		if (minutes > 0) parts.push(`${minutes}m`);
		if (seconds > 0) parts.push(`${seconds}s`);

		return parts.join(' ') || '0s';
	}

	function parseTextInput(text: string): boolean {
		if (!text) {
			clearValue();
			return true;
		}

		const totalSeconds = parseComplexDuration(text);
		if (totalSeconds === 0 && text !== '0' && text !== '0s') {
			return false;
		}

		updateValue(totalSeconds);
		return true;
	}

	// Update value and notify
	function updateValue(seconds: number) {
		const newValue = `${seconds}s`;
		value = newValue;
		onchange?.(newValue);
		textInput = durationToString(newValue);
	}

	let lastValue = $state<string | null | undefined>(undefined);

	// Resync on form change
	$effect(() => {
		if (value === lastValue) return;
		lastValue = value;
		textInput = isZeroed ? '' : durationToString(value);
	});

	// Sync picker values when value changes
	$effect(() => {
		if (!value) {
			pickerYears = 0;
			pickerMonths = 0;
			pickerDays = 0;
			pickerHours = 0;
			pickerMinutes = 0;
			pickerSeconds = 0;
			return;
		}

		const totalSeconds = parseDurationToSeconds(value);

		pickerYears = Math.floor(totalSeconds / 31536000);
		let remaining = totalSeconds % 31536000;

		pickerMonths = Math.floor(remaining / 2592000);
		remaining = remaining % 2592000;

		pickerDays = Math.floor(remaining / 86400);
		pickerHours = Math.floor((remaining % 86400) / 3600);
		pickerMinutes = Math.floor((remaining % 3600) / 60);
		pickerSeconds = remaining % 60;
	});

	// Apply picker values
	function applyPickerValues() {
		const totalSeconds =
			pickerYears * 31536000 +
			pickerMonths * 2592000 +
			pickerDays * 86400 +
			pickerHours * 3600 +
			pickerMinutes * 60 +
			pickerSeconds;

		updateValue(totalSeconds);
		open = false;
	}

	// Reset picker values
	function resetPickerValues() {
		pickerYears = 0;
		pickerMonths = 0;
		pickerDays = 0;
		pickerHours = 0;
		pickerMinutes = 0;
		pickerSeconds = 0;
		updateValue(0);
		open = false;
	}

	// Clear value handler
	function clearValue() {
		value = '0s';
		onchange?.(value);
		textInput = '';
	}

	// Handle keyboard events
	function handleKeydown(e: KeyboardEvent) {
		e.stopPropagation();
		if (e.key === 'Enter') {
			parseTextInput(textInput);
		} else if (e.key === 'Escape') {
			if (open) {
				open = false;
			} else {
				textInput = durationToString(value);
			}
		} else if (e.key === 'ArrowDown' && !open) {
			e.preventDefault();
			open = true;
		}
	}
</script>

<div class={cn('relative w-full', className)}>
	{#if label}
		<div class="mb-2 px-4">
			<div class="flex items-center gap-2">
				<label for={id} class="text-sm font-medium text-foreground">
					{label}
				</label>
				{#if required}
					<span
						class="inline-flex items-center rounded-full bg-muted/50 px-2 py-0.5 text-xs font-light text-muted-foreground"
					>
						Required
					</span>
				{/if}
			</div>
		</div>
	{/if}

	<div class="px-4">
		<div
			class={cn(
				'group relative rounded-lg border bg-card transition-all duration-200',
				'border-gray-200 dark:border-border/60',
				!disabled && 'hover:border-gray-300 dark:hover:border-border',
				disabled ? 'cursor-not-allowed opacity-60' : 'hover:shadow-sm'
			)}
		>
			<div class="flex items-center">
				<!-- Text input field -->
				<div class="relative flex-1">
					<Input
						bind:value={textInput}
						onblur={() => parseTextInput(textInput)}
						onkeydown={handleKeydown}
						placeholder={placeholder || 'e.g., 1h 30m, 90s, or 2d'}
						class="border-0 pr-10 pl-10 focus:ring-0"
						{id}
						{required}
						{disabled}
					/>
					<Clock
						class="absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-muted-foreground"
					/>
				</div>

				<!-- Duration picker popover trigger -->
				<Popover.Root bind:open>
					<Popover.Trigger>
						{#snippet child({ props })}
							<Button
								{...props}
								variant="ghost"
								size="icon"
								class="mr-1 h-8 w-8 shrink-0"
								{disabled}
							>
								<ClockPlus class="h-4 w-4" />
								<span class="sr-only">Pick duration</span>
							</Button>
						{/snippet}
					</Popover.Trigger>
					<Popover.Content class="w-auto overflow-hidden p-4" align="end">
						<div class="space-y-4">
							<div class="text-sm font-medium">Set Duration</div>

							<!-- Time unit inputs -->
							<div class="grid grid-cols-3 gap-3">
								<div class="space-y-1">
									<label
										for="picker-years"
										class="text-xs text-muted-foreground">Years</label
									>
									<Input
										id="picker-years"
										type="number"
										bind:value={pickerYears}
										min="0"
										class="h-8"
									/>
								</div>
								<div class="space-y-1">
									<label
										for="picker-months"
										class="text-xs text-muted-foreground">Months</label
									>
									<Input
										id="picker-months"
										type="number"
										bind:value={pickerMonths}
										min="0"
										max="11"
										class="h-8"
									/>
								</div>
								<div class="space-y-1">
									<label for="picker-days" class="text-xs text-muted-foreground"
										>Days</label
									>
									<Input
										id="picker-days"
										type="number"
										bind:value={pickerDays}
										min="0"
										max="30"
										class="h-8"
									/>
								</div>
								<div class="space-y-1">
									<label
										for="picker-hours"
										class="text-xs text-muted-foreground">Hours</label
									>
									<Input
										id="picker-hours"
										type="number"
										bind:value={pickerHours}
										min="0"
										max="23"
										class="h-8"
									/>
								</div>
								<div class="space-y-1">
									<label
										for="picker-minutes"
										class="text-xs text-muted-foreground">Minutes</label
									>
									<Input
										id="picker-minutes"
										type="number"
										bind:value={pickerMinutes}
										min="0"
										max="59"
										class="h-8"
									/>
								</div>
								<div class="space-y-1">
									<label
										for="picker-seconds"
										class="text-xs text-muted-foreground">Seconds</label
									>
									<Input
										id="picker-seconds"
										type="number"
										bind:value={pickerSeconds}
										min="0"
										max="59"
										class="h-8"
									/>
								</div>
							</div>

							<!-- Preview -->
							{#if pickerYears > 0 || pickerMonths > 0 || pickerDays > 0 || pickerHours > 0 || pickerMinutes > 0 || pickerSeconds > 0}
								<div class="rounded-md bg-muted/50 px-3 py-2">
									<div class="text-xs text-muted-foreground">Preview</div>
									<div class="text-sm font-medium">
										{#if pickerYears > 0}{pickerYears}y
										{/if}
										{#if pickerMonths > 0}{pickerMonths}mo
										{/if}
										{#if pickerDays > 0}{pickerDays}d
										{/if}
										{#if pickerHours > 0}{pickerHours}h
										{/if}
										{#if pickerMinutes > 0}{pickerMinutes}m
										{/if}
										{#if pickerSeconds > 0}{pickerSeconds}s{/if}
									</div>
								</div>
							{/if}

							<!-- Actions -->
							<div class="flex gap-2">
								<Button
									variant="outline"
									size="sm"
									class="flex-1"
									onclick={resetPickerValues}
								>
									Clear
								</Button>
								<Button size="sm" class="flex-1" onclick={applyPickerValues}>
									Apply
								</Button>
							</div>
						</div>
					</Popover.Content>
				</Popover.Root>

				<!-- Clear button -->
				<Button
					type="button"
					variant="ghost"
					size="icon"
					disabled={isZeroed || disabled}
					class="mr-1 h-8 w-8 shrink-0 hover:text-destructive disabled:opacity-20"
					onclick={clearValue}
				>
					<X class="h-4 w-4" />
				</Button>
			</div>

			<!-- Quick actions -->
			{#if quickActions.length > 0}
				<div class="border-t border-gray-200 px-2 py-1 dark:border-border/40">
					<div class="flex items-center gap-1">
						{#each quickActions as action, i (i)}
							<Button
								type="button"
								variant="ghost"
								size="sm"
								class="h-7 px-2 text-xs"
								onclick={() => parseTextInput(action.time)}
								{disabled}
							>
								{action.label}
							</Button>
						{/each}
					</div>
				</div>
			{/if}
		</div>

		{#if !isZeroed && textInput}
			<div class="mt-3 text-xs text-muted-foreground">
				{#if resolvedDate}
					Duration ends: <span class="font-medium">
						{resolvedDate.toLocaleString()}</span
					>
				{:else}
					Duration: <span class="font-medium"> {textInput}</span>
				{/if}
			</div>
		{/if}

		{#if description}
			<div class="mt-2 text-xs leading-relaxed text-muted-foreground">
				{description}
			</div>
		{/if}
	</div>

	{#if fieldError}
		<div class="mt-3 px-4">
			<div
				class="flex flex-row items-start gap-2 rounded-md bg-destructive/10 p-2 text-xs text-destructive"
			>
				<CircleAlert class="mt-0.5 h-3.5 w-3.5 shrink-0" />
				<span class="font-medium">{fieldError}</span>
			</div>
		</div>
	{/if}
</div>
