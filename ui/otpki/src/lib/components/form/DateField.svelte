<script lang="ts">
	import {
		CalendarDate,
		CalendarDateTime,
		type DateValue,
		getLocalTimeZone
	} from '@internationalized/date';
	import {
		Calendar as CalendarIcon,
		CalendarPlus,
		CircleAlert,
		X
	} from '@lucide/svelte';
	import { parseDate } from 'chrono-node';

	import { goZeroTimeISOStr, isZeroTimestamp } from '#lib/utils/formatters';
	import { cn } from '#lib/utils/shadcn';

	import Button from '../shadcn/ui/button/button.svelte';
	import { Calendar } from '../shadcn/ui/calendar';
	import { Input } from '../shadcn/ui/input';
	import * as Popover from '../shadcn/ui/popover';

	interface QuickAction {
		label: string;
		text: string;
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
		includeTime?: boolean;
	}

	let {
		value = $bindable(),
		onchange,
		id,
		placeholder = 'Select date',
		disabled = false,
		required = false,
		class: className,
		label,
		description,
		fieldError,
		quickActions = [],
		includeTime = false
	}: Props = $props();

	let open = $state(false);
	let inputValue = $state('');
	let calendarValue = $state<DateValue | undefined>(undefined);
	let lastValue = $state<string | null | undefined>(undefined);

	let isZeroed = $derived(isZeroTimestamp(value));

	// ISO string to DateValue
	function isoStringToDate(
		isoString: string | null | undefined
	): DateValue | undefined {
		if (!isoString || isZeroTimestamp(isoString)) return undefined;

		try {
			const date = new Date(isoString);
			if (isNaN(date.getTime())) return undefined;
			return dateToCalendar(date);
		} catch {
			return undefined;
		}
	}

	// Convert DateValue to ISO string
	function dateToISOString(date: DateValue | undefined): string {
		if (!date) return goZeroTimeISOStr;

		const jsDate = date.toDate(getLocalTimeZone());
		return jsDate.toISOString();
	}

	function dateToCalendar(date: Date): CalendarDate | CalendarDateTime {
		if (includeTime) {
			return new CalendarDateTime(
				date.getFullYear(),
				date.getMonth() + 1,
				date.getDate(),
				date.getHours(),
				date.getMinutes(),
				date.getSeconds()
			);
		} else {
			return new CalendarDate(
				date.getFullYear(),
				date.getMonth() + 1,
				date.getDate()
			);
		}
	}

	// Format date for display
	function formatDate(date: DateValue | undefined): string {
		if (!date) return '';

		const jsDate = date.toDate(getLocalTimeZone());

		if (includeTime) {
			return jsDate.toLocaleString('en-US', {
				year: 'numeric',
				month: 'short',
				day: 'numeric',
				hour: '2-digit',
				minute: '2-digit'
			});
		} else {
			return jsDate.toLocaleDateString('en-US', {
				year: 'numeric',
				month: 'long',
				day: 'numeric'
			});
		}
	}

	// Parse text input using chrono lib
	function parseTextInput(text: string): boolean {
		if (!text) {
			clearValue();
			return true;
		}

		const parsed = parseDate(text);
		if (parsed) {
			isEditing = true;
			calendarValue = dateToCalendar(parsed);
			handleChange();
			return true;
		}
		return false;
	}

	let isEditing = $state(false);

	$effect(() => {
		if (isEditing || value === lastValue) {
			return;
		}

		lastValue = value;
		const newCalendarValue = isoStringToDate(value);
		calendarValue = newCalendarValue;
		inputValue = formatDate(newCalendarValue);
	});

	function clearValue() {
		isEditing = true;
		calendarValue = undefined;
		inputValue = '';
		value = goZeroTimeISOStr;
		lastValue = goZeroTimeISOStr;
		onchange?.(goZeroTimeISOStr);
		setTimeout(() => {
			isEditing = false;
		}, 0); // for state updates
	}

	// Update value when calendar changes
	function handleChange() {
		isEditing = true;
		const newValue = dateToISOString(calendarValue);
		value = newValue;
		lastValue = newValue;
		onchange?.(newValue);
		inputValue = formatDate(calendarValue);
		setTimeout(() => {
			isEditing = false;
		}, 0); // for state updates
	}

	// Handle calendar selection
	function handleCalendarChange(newValue: DateValue | undefined) {
		calendarValue = newValue;
		handleChange();
		open = false;
	}

	// Handle keyboard events
	function handleKeydown(e: KeyboardEvent) {
		e.stopPropagation();
		if (e.key === 'Enter') {
			parseTextInput(inputValue);
		} else if (e.key === 'Escape') {
			open = false;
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
						bind:value={inputValue}
						onblur={() => parseTextInput(inputValue)}
						onkeydown={handleKeydown}
						placeholder={placeholder || 'Tomorrow, next week, or pick a date'}
						class="border-0 pr-10 pl-10 focus:ring-0"
						{id}
						{required}
						{disabled}
					/>
					<CalendarIcon
						class="absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-muted-foreground"
					/>
				</div>

				<!-- Calendar popover trigger -->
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
								<CalendarPlus class="h-4 w-4" />
								<span class="sr-only">Pick date</span>
							</Button>
						{/snippet}
					</Popover.Trigger>
					<Popover.Content class="w-auto overflow-hidden p-0" align="end">
						<Calendar
							type="single"
							bind:value={calendarValue}
							onValueChange={handleCalendarChange}
							captionLayout="dropdown"
						/>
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
						{#each quickActions as action (action.label)}
							<Button
								type="button"
								variant="ghost"
								size="sm"
								class="h-7 px-2 text-xs"
								onclick={() => parseTextInput(action.text)}
								{disabled}
							>
								{action.label}
							</Button>
						{/each}
					</div>
				</div>
			{/if}
		</div>

		{#if calendarValue && !isZeroed}
			<div class="mt-3 text-xs text-muted-foreground">
				Selected: <span class="font-medium">{formatDate(calendarValue)}</span>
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
