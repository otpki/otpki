<script lang="ts">
	import { untrack } from 'svelte';
	import { get } from 'svelte/store';
	import { fieldProxy, type SuperForm } from 'sveltekit-superforms';

	import {
		goZeroTimeISOStr,
		isNoExpirationTimestamp,
		isZeroTimestamp,
		noExpirationTimeISOStr
	} from '#lib/utils/formatters';

	import { Checkbox } from '../shadcn/ui/checkbox';
	import * as Tabs from '../shadcn/ui/tabs';
	import DateField from './DateField.svelte';
	import DurationField from './DurationField.svelte';

	interface Props {
		form: SuperForm<Record<string, unknown>>;
		label?: string;
		description?: string;
		disabled?: boolean;
		required?: boolean;
		fieldError?: string;
		fieldErrors?: Record<string, string>;
		endDateField: string;
		durationField?: string;
		noExpirationLabel?: string;
		value?: string | null;
		onchange?: (value: string) => void;
	}

	type TabKey = 'duration' | 'endDate';

	let {
		form,
		label,
		description,
		disabled = false,
		required = false,
		fieldError,
		fieldErrors = {},
		endDateField,
		durationField,
		noExpirationLabel = 'No Expiration',
		value = $bindable(),
		onchange
	}: Props = $props();

	const ZERO_DURATION = '0s';
	const hasDuration = !!durationField;

	const durationStore = $derived(
		durationField ? fieldProxy(form, durationField) : undefined
	);

	// Seed pre existing duration val
	let durationValue = $state<string | null | undefined>(
		durationStore
			? (get(durationStore) as string | null | undefined)
			: undefined
	);
	let noExpirationChecked = $state(isNoExpirationTimestamp(value));
	let activeTab = $state<TabKey>(
		determineActiveTab(
			value,
			durationValue,
			hasDuration ? 'duration' : 'endDate'
		)
	);
	let previousEndDate = $state<string | null | undefined>(undefined);
	let previousDuration = $state<string | null | undefined>(undefined);
	let previousTab = $state<TabKey>(hasDuration ? 'duration' : 'endDate');

	$effect(() => {
		if (!durationStore) {
			durationValue = undefined;
			return;
		}

		const unsubscribe = durationStore.subscribe((nextValue) => {
			durationValue = nextValue as string | null | undefined;
		});

		return unsubscribe;
	});

	function setDurationValue(nextValue: string) {
		if (durationStore) {
			durationStore.set(nextValue);
		}
	}

	function setEndDateValue(nextValue: string) {
		value = nextValue;
		onchange?.(nextValue);
	}

	function isZeroDuration(duration: string | null | undefined): boolean {
		return !duration || duration === ZERO_DURATION || duration === '';
	}

	function hasConcreteEndDate(dateValue: string | null | undefined): boolean {
		return !isZeroTimestamp(dateValue) && !isNoExpirationTimestamp(dateValue);
	}

	function determineActiveTab(
		endDateValue: string | null | undefined,
		durationValue: string | null | undefined,
		fallbackTab: TabKey
	): TabKey {
		if (!hasDuration) return 'endDate';
		if (isNoExpirationTimestamp(endDateValue)) return 'endDate';
		if (!isZeroDuration(durationValue)) return 'duration';
		if (hasConcreteEndDate(endDateValue)) return 'endDate';
		return fallbackTab;
	}

	$effect(() => {
		if (hasConcreteEndDate(value)) {
			previousEndDate = value;
		}
	});

	// Only value changes retab, manual tab picks stay put
	$effect(() => {
		const endDate = value;
		const duration = durationValue;
		untrack(() => {
			if (!isZeroDuration(duration)) {
				previousDuration = duration;
			}

			noExpirationChecked = isNoExpirationTimestamp(endDate);
			activeTab = determineActiveTab(endDate, duration, previousTab);
			if (!noExpirationChecked) {
				previousTab = activeTab;
			}
		});
	});

	function handleNoExpirationToggle(checked: boolean) {
		noExpirationChecked = checked;

		if (checked) {
			if (hasConcreteEndDate(value)) {
				previousEndDate = value;
			}
			if (!isZeroDuration(durationValue)) {
				previousDuration = durationValue;
			}
			previousTab = activeTab;
			activeTab = 'endDate';
			setEndDateValue(noExpirationTimeISOStr);
			if (hasDuration) {
				setDurationValue(ZERO_DURATION);
			}
			return;
		}

		if (hasDuration && previousTab === 'duration') {
			activeTab = 'duration';
			setEndDateValue(goZeroTimeISOStr);
			setDurationValue(previousDuration ?? ZERO_DURATION);
			return;
		}

		activeTab = 'endDate';
		setEndDateValue(previousEndDate ?? goZeroTimeISOStr);
		if (hasDuration) {
			setDurationValue(ZERO_DURATION);
		}
	}

	function handleTabChange(nextTab: string) {
		if (!hasDuration || noExpirationChecked) return;

		const resolvedTab = nextTab === 'endDate' ? 'endDate' : 'duration';
		activeTab = resolvedTab;
		previousTab = resolvedTab;
	}

	function handleDurationChange(nextValue: string) {
		setDurationValue(nextValue);
		if (!isZeroDuration(nextValue)) {
			previousDuration = nextValue;
		}
		if (!noExpirationChecked) {
			activeTab = 'duration';
			previousTab = 'duration';
			if (!isZeroTimestamp(value)) {
				setEndDateValue(goZeroTimeISOStr);
			}
		}
	}

	function handleEndDateChange(nextValue: string) {
		setEndDateValue(nextValue);
		if (hasConcreteEndDate(nextValue)) {
			previousEndDate = nextValue;
		}
		if (!noExpirationChecked) {
			activeTab = 'endDate';
			previousTab = 'endDate';
			if (hasDuration) {
				setDurationValue(ZERO_DURATION);
			}
		}
	}

	const durationError = $derived(
		durationField ? fieldErrors[durationField] : undefined
	);
	const endDateError = $derived(fieldErrors[endDateField] || fieldError);
</script>

<div class="space-y-3">
	{#if label}
		<div class="flex items-center gap-2">
			<h4 class="text-sm font-medium text-foreground">{label}</h4>
			{#if required}
				<span
					class="inline-flex items-center rounded-full bg-muted/50 px-2 py-0.5 text-xs font-light text-muted-foreground"
				>
					Required
				</span>
			{/if}
		</div>
	{/if}

	<div class="rounded-lg border bg-card p-4">
		<div class="mb-4 flex items-start gap-2 rounded-md border p-3">
			<Checkbox
				id={`${endDateField}-no-expiration`}
				checked={noExpirationChecked}
				{disabled}
				onCheckedChange={(checked) => handleNoExpirationToggle(!!checked)}
			/>
			<div class="space-y-1">
				<label
					for={`${endDateField}-no-expiration`}
					class="text-sm font-medium text-foreground"
				>
					{noExpirationLabel}
				</label>
				<p class="text-xs text-muted-foreground">
					Set the end date to 9999-12-31 23:59:59 UTC.
				</p>
			</div>
		</div>

		<Tabs.Root value={activeTab} onValueChange={handleTabChange}>
			<Tabs.List class="mb-4 w-full">
				{#if hasDuration}
					<Tabs.Trigger
						value="duration"
						class="flex-1"
						disabled={disabled || noExpirationChecked}
					>
						Duration
					</Tabs.Trigger>
				{/if}
				<Tabs.Trigger
					value="endDate"
					class="flex-1"
					disabled={disabled || noExpirationChecked}
				>
					End Date
				</Tabs.Trigger>
			</Tabs.List>

			{#if hasDuration}
				<Tabs.Content value="duration">
					<DurationField
						value={durationValue ?? ZERO_DURATION}
						onchange={handleDurationChange}
						disabled={disabled || noExpirationChecked}
						fieldError={durationError}
					/>
				</Tabs.Content>
			{/if}

			<Tabs.Content value="endDate">
				<DateField
					{value}
					onchange={handleEndDateChange}
					disabled={disabled || noExpirationChecked}
					includeTime={true}
					fieldError={endDateError}
				/>
			</Tabs.Content>
		</Tabs.Root>
	</div>

	{#if description}
		<div class="text-xs leading-relaxed text-muted-foreground">
			{description}
		</div>
	{/if}
</div>
