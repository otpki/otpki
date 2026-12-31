<script lang="ts">
	import type { DescField, DescMessage } from '@bufbuild/protobuf';
	import {
		ChevronDown,
		ChevronRight,
		ChevronUp,
		CircleAlert,
		CircleQuestionMark,
		Info,
		Plus,
		X
	} from '@lucide/svelte';
	import * as _ from 'lodash-es';
	import type { Component } from 'svelte';
	import { untrack } from 'svelte';
	import type { Writable } from 'svelte/store';
	import { slide } from 'svelte/transition';
	import type { SuperForm } from 'sveltekit-superforms';
	import { fieldProxy, fileProxy } from 'sveltekit-superforms';

	import { Button, buttonVariants } from '#lib/components/shadcn/ui/button';
	import { Checkbox } from '#lib/components/shadcn/ui/checkbox';
	import * as Collapsible from '#lib/components/shadcn/ui/collapsible';
	import * as Form from '#lib/components/shadcn/ui/form';
	import { Input } from '#lib/components/shadcn/ui/input';
	import * as RadioGroup from '#lib/components/shadcn/ui/radio-group';
	import { Switch } from '#lib/components/shadcn/ui/switch';
	import { Textarea } from '#lib/components/shadcn/ui/textarea';
	import * as Tooltip from '#lib/components/shadcn/ui/tooltip';
	import type {
		FieldConditionResult,
		FormFieldConfig,
		FormOptions
	} from '#lib/types/components/form.svelte';
	import type { ProfileSlot } from '#lib/utils/csr-attributes';
	import { useAdvancedVisibility } from '#lib/utils/form-advanced';
	import { useConditionEvaluator } from '#lib/utils/form-conditions';
	import {
		checkPathInArr,
		checkPathInObj,
		formatFieldLabel,
		generateFormFields,
		hasSignificantValue,
		mapFieldToFormConfig
	} from '#lib/utils/protobuf-forms';
	import { cn } from '#lib/utils/shadcn';

	import AnyField from './AnyField.svelte';
	import Combobox, { type ComboboxOption } from './Combobox.svelte';
	import DateField from './DateField.svelte';
	import DurationField from './DurationField.svelte';
	import FileUploadField from './FileUploadField.svelte';
	import FormField from './FormField.svelte';
	import QueryField from './QueryField.svelte';
	import SecretField from './SecretField.svelte';
	import TemplateField from './TemplateField.svelte';

	interface Props {
		// eslint-disable-next-line @typescript-eslint/no-explicit-any -- heterogeneous form values dispatched per field type
		form: SuperForm<any>;
		field: FormFieldConfig;
		parentPath?: string;
		fieldOptions?: FormOptions;
		nestingLevel?: number;
		fieldErrors?: Record<string, string>;
	}

	let {
		form,
		field,
		parentPath = '',
		fieldOptions = {},
		nestingLevel = 0,
		fieldErrors = {}
	}: Props = $props();

	let { form: formData, allErrors } = form;
	$effect(() => {
		if ($allErrors.length > 0) {
			console.log(
				'ERRORS: \n' +
					_.map(
						$allErrors,
						(v, i) => `${i + 1}. ${v.path}:\n${v.messages.join('\n')}`
					).join('\n\n')
			);
		}
	});
	const evaluator = useConditionEvaluator();
	const advancedVisible = useAdvancedVisibility();

	// Build the actual field path
	const fieldPath = $derived(
		parentPath ? `${parentPath}.${field.name}` : field.name
	);

	// Check if this field has a file upload configuration
	const fileUploadConfig = $derived(
		checkPathInObj(fieldOptions.fileUploadFields, fieldPath)
	);

	// Use fileProxy for file uploads, else fieldProxy
	// eslint-disable-next-line @typescript-eslint/no-explicit-any -- proxied value type varies per field type
	let proxy: Writable<any> = $derived(
		fileUploadConfig ? fileProxy(form, fieldPath) : fieldProxy(form, fieldPath)
	);

	// Get the server error for this specific field
	const fieldError = $derived(
		fieldErrors[fieldPath] && fieldErrors[fieldPath] !== ''
			? fieldErrors[fieldPath]
			: undefined
	);

	// Check if this field has a query configuration
	const queryConfig = $derived(
		checkPathInObj(fieldOptions.queryFields, fieldPath)
	);

	const fieldActionConfig = $derived(
		checkPathInObj(fieldOptions.fieldActions, fieldPath)
	);

	// Check if this field has an Any field configuration
	const anyFieldConfig = $derived(
		checkPathInObj(fieldOptions.anyFields, fieldPath)
	);

	// Check if field has template configuration
	const templateConfig = $derived(
		checkPathInObj(fieldOptions.templateFields, fieldPath)
	);

	// Check if this field has a custom component mapping
	const customComponentConfig = $derived(
		field.custom ?? checkPathInObj(fieldOptions.componentMap, fieldPath)
	);

	// Track which optional fields are shown + nested
	let shownOptionalFields = $state<string[]>(
		_.isPlainObject($proxy)
			? Object.keys(
					_.pickBy($proxy as Record<string, unknown>, hasSignificantValue)
				)
			: []
	);

	// Helper to get field name consistently
	const getFieldName = (f: DescField) => f.jsonName || f.localName || f.name;

	// Track active tab for oneof fields
	const oneofFieldNames = (field.fieldDescriptor?.oneof?.fields ?? []).map(
		getFieldName
	);

	let activeOneofTab = $state<string>(
		oneofFieldNames.find((name) =>
			hasSignificantValue(
				_.get($formData, parentPath ? `${parentPath}.${name}` : name)
			)
		) ??
			oneofFieldNames[0] ??
			''
	);

	// Track collapsed state for nested message fields
	let isOpen = $state(true);

	// central evaluator owns conditions + forced values, this just reads our slice
	const conditionResult: FormFieldConfig & FieldConditionResult = $derived({
		...field,
		...(evaluator?.result(fieldPath, field.defaultValue) ?? {})
	});

	// Track displayed label on select comboboxes
	let selectedLabel = $state<string | null>(null);

	const conditionalValidationError = $derived.by(() => {
		if (conditionResult.validate && $proxy) {
			return conditionResult.validate($proxy);
		}
	});

	// Commit configured defaults to form data so displayed and sent values stay
	// in sync. Insignificant type defaults ('', false, '0s', [], {}) and
	// timestamps ("now" is not a real default) are skipped. A committed default
	// keeps following the configured default (e.g. a port tracking encryption)
	// until the user enters a different value.
	//
	// AnyField resets configData to just @type on init and on type switch —
	// when the parent's @type changes, a cleared field re-commits its default.
	// User clears (select deselect, array clear-all, last-item removal) mark
	// clearedByUser and stay empty instead of snapping back to the default.
	const parent = $derived(
		parentPath ? _.get($formData, parentPath) : $formData
	);
	const parentType = $derived(
		parent && typeof parent === 'object' ? _.get(parent, '@type') : undefined
	);
	let committedDefault: unknown;
	let clearedByUser = false;
	let lastParentType: unknown = untrack(() => parentType);
	$effect(() => {
		if (parentType !== lastParentType) {
			lastParentType = parentType;
			committedDefault = undefined;
			clearedByUser = false;
		}
		const defaultValue = conditionResult?.defaultValue;
		if (
			field.type === 'timestamp' ||
			conditionResult?.visible === false ||
			!hasSignificantValue(defaultValue)
		) {
			return;
		}
		if ($proxy === undefined) {
			if (!clearedByUser) {
				committedDefault = _.cloneDeep(defaultValue);
				proxy.set(_.cloneDeep(defaultValue));
			}
			return;
		}
		if (
			!_.isEqual($proxy, defaultValue) &&
			_.isEqual($proxy, committedDefault)
		) {
			committedDefault = _.cloneDeep(defaultValue);
			proxy.set(_.cloneDeep(defaultValue));
		}
	});

	// Handle oneof tab changes - clear other fields when switching
	function handleOneofTabChange(newTab: string) {
		if (field.type === 'custom' && field?.fieldDescriptor?.oneof) {
			// Clear all oneof fields first
			field.fieldDescriptor.oneof.fields.forEach((oneofField) => {
				const fieldName = getFieldName(oneofField);
				if (fieldName !== newTab) {
					// Clear this field
					const fieldPath = parentPath
						? `${parentPath}.${fieldName}`
						: fieldName;
					const proxy = fieldProxy(form, fieldPath);
					proxy.set(undefined);
				}
			});
		}
		activeOneofTab = newTab;
	}

	// Compute styles based on options
	const shouldShowLabel = $derived(
		!(
			fieldOptions.hideLabelOnNesting &&
			field.type === 'custom' &&
			field.fieldDescriptor?.fieldKind === 'message' &&
			field.fieldDescriptor.message
		) && !checkPathInArr(fieldOptions.skipLabels, fieldPath)
	);

	const shouldShowDescription = $derived(
		fieldOptions.showDescriptions !== false && field.description
	);

	// Helper to render enum options
	const renderEnumOptions = (options: FormFieldConfig['options']) => {
		if (!options) return [];
		return Object.entries(options)
			.filter(
				([k]) => !k.toLowerCase().includes('unspecified') && isNaN(Number(k))
			)
			.map(([label, value]) => ({
				label, // Display name (ie: "API")
				value: String(value) // Full enum name (ie: "ISSUING_PROTOCOL_API")
			}));
	};

	// User-initiated clear — keeps defaults from re-committing until the
	// parent's @type changes (AnyField init / type switch)
	function clearField() {
		clearedByUser = true;
		$proxy = undefined;
	}

	// Recursively check if a message has any required fields at any depth
	function hasRequiredNestedFields(
		messageDescriptor: DescMessage,
		options: FormOptions,
		basePath: string
	): boolean {
		const fields = generateFormFields(messageDescriptor, options, basePath);

		for (const field of fields) {
			if (field.required) {
				return true;
			}

			// If message field, check children
			if (
				field.type === 'custom' &&
				field.fieldDescriptor?.fieldKind === 'message' &&
				field.fieldDescriptor.message
			) {
				const nestedOpts = field.fieldOptions || options;
				const nestedPath = `${basePath}.${field.name}`;
				return hasRequiredNestedFields(
					field.fieldDescriptor.message,
					nestedOpts,
					nestedPath
				);
			}
		}

		return false;
	}

	function getFieldsWithOptions(
		messageDescriptor: DescMessage,
		basePath: string = fieldPath
	) {
		const optionsToUse = field.fieldOptions || fieldOptions;
		return generateFormFields(messageDescriptor, optionsToUse, basePath);
	}

	// Get required and optional fields for message types
	function getFieldsByRequirement(messageDescriptor: DescMessage) {
		// Advanced-marked nested fields hide while the toggle is off; required
		// fields always stay reachable so a misconfiguration can't deadlock.
		const fields = getFieldsWithOptions(messageDescriptor).filter(
			(f) => !f.advanced || f.required || advancedVisible()
		);

		const requiredFields: FormFieldConfig[] = [];
		const optionalFields: FormFieldConfig[] = [];
		const shownByDefault: FormFieldConfig[] = [];

		fields.forEach((f) => {
			const resolvedPath = `${fieldPath}.${f.name}`;
			const isRequired =
				f.required ||
				(f.type === 'custom' &&
					f.fieldDescriptor?.fieldKind === 'message' &&
					f.fieldDescriptor.message &&
					hasRequiredNestedFields(
						f.fieldDescriptor.message,
						f.fieldOptions || field.fieldOptions || fieldOptions,
						resolvedPath
					));
			let isDisplayed = checkPathInArr(
				fieldOptions?.shownOptionalFields,
				resolvedPath
			);
			(isRequired
				? requiredFields
				: isDisplayed
					? shownByDefault
					: optionalFields
			).push(f);
		});

		return {
			required: requiredFields,
			optional: optionalFields,
			shownByDefault
		};
	}
</script>

{#if conditionResult.visible === false}
	<!-- Field hidden by condition, must check for boolean false (not undefined). Same goes for nest fields below. -->
{:else if customComponentConfig}
	{@const CustomComponent = customComponentConfig.component as Component}
	<div class="mb-4 w-full px-4">
		<CustomComponent
			{form}
			bind:value={$proxy}
			onchange={(value: string) => {
				selectedLabel = value;
			}}
			options={renderEnumOptions(conditionResult.options || field.options)}
			id={customComponentConfig?.props?.id || 'custom_'}
			disabled={conditionResult.disabled}
			required={conditionResult.required}
			label={conditionResult.label}
			description={conditionResult.description || field.description}
			{fieldErrors}
			{fieldError}
			{...customComponentConfig.props || {}}
			{...conditionResult.props || {}}
		/>
		<!-- NOTE: Overriding the custom config props and any others with the conditional "props" res  -->
	</div>
{:else if field.type === 'custom' && field?.fieldDescriptor?.oneof && (field.fieldDescriptor?.fieldKind as string) == 'oneof'}
	{@const oneofFields = field.fieldDescriptor.oneof.fields}

	<div
		class="my-4 w-full space-y-2"
		style={nestingLevel === 1
			? 'padding-inline: calc((var(--spacing) * 4) + 1px);'
			: ''}
	>
		<div class="space-y-2 px-4">
			{#if shouldShowLabel}
				<div class="flex items-center gap-2">
					<h4 class="text-sm font-medium text-foreground">
						{field.label}
						{#if field.required && fieldOptions.requiredIndicator !== false}
							<span class="ml-0.5 text-sm text-destructive">*</span>
						{/if}
					</h4>
					{#if field.description}
						<Tooltip.Root>
							<Tooltip.Trigger>
								<Info class="h-3.5 w-3.5 text-muted-foreground" />
							</Tooltip.Trigger>
							<Tooltip.Content>
								<p class="max-w-xs text-sm">{field.description}</p>
							</Tooltip.Content>
						</Tooltip.Root>
					{/if}
				</div>
			{/if}

			<RadioGroup.Root
				bind:value={activeOneofTab}
				onValueChange={handleOneofTabChange}
				class="gap-0"
			>
				<div
					class={cn(
						'divide-y overflow-hidden rounded-lg border',
						'border-gray-300 dark:border-border/50'
					)}
				>
					{#each oneofFields as oneofField (oneofField.name)}
						{@const oneofFieldName = getFieldName(oneofField)}
						{@const isActive = activeOneofTab === oneofFieldName}
						<div
							class={cn(
								'border-l-4 transition-colors duration-200',
								isActive
									? 'border-l-primary bg-primary/5 dark:bg-primary/10'
									: 'border-l-transparent hover:bg-muted/20'
							)}
						>
							<label
								class="flex cursor-pointer items-center gap-3 px-4 py-3"
								for={`${fieldPath}-${oneofFieldName}`}
							>
								<RadioGroup.Item
									value={oneofFieldName}
									id={`${fieldPath}-${oneofFieldName}`}
									class="h-4 w-4 shrink-0"
								/>
								<span class="flex-1 text-sm font-medium text-foreground">
									{formatFieldLabel(oneofField.name)}
								</span>
								<ChevronRight
									class="h-4 w-4 shrink-0 transition-transform duration-200 {isActive
										? 'rotate-90 text-primary'
										: 'text-muted-foreground'}"
								/>
							</label>

							{#if isActive}
								{@const mappedField = mapFieldToFormConfig(
									oneofField,
									fieldOptions,
									oneofFieldName
								)}
								{@const oneofParentPath = parentPath}
								{@const oneofFieldPath = oneofParentPath
									? `${oneofParentPath}.${oneofFieldName}`
									: oneofFieldName}
								{@const oneofConditionResult =
									evaluator?.result(oneofFieldPath)}
								{#if oneofConditionResult?.visible !== false}
									<div
										transition:slide={{ duration: 200 }}
										class="border-t border-gray-200 pt-2 pb-1 dark:border-border/40"
									>
										<FormField
											{form}
											field={{
												...mappedField,
												disabled:
													oneofConditionResult?.disabled ||
													mappedField.disabled,
												required:
													oneofConditionResult?.required ||
													mappedField.required,
												label: oneofConditionResult?.label || mappedField.label,
												placeholder:
													oneofConditionResult?.placeholder ||
													mappedField.placeholder
											}}
											parentPath={oneofParentPath}
											fieldOptions={{
												...fieldOptions,
												skipLabels: [
													...(fieldOptions.skipLabels ?? []),
													oneofFieldPath
												]
											}}
											nestingLevel={0}
											{fieldErrors}
										/>
									</div>
								{/if}
							{/if}
						</div>
					{/each}
				</div>
			</RadioGroup.Root>
		</div>
	</div>
{:else if anyFieldConfig}
	<AnyField
		{form}
		{fieldPath}
		resolve={anyFieldConfig}
		disabled={conditionResult.disabled}
		{fieldError}
		{fieldOptions}
		{nestingLevel}
	/>
{:else if field.type === 'custom' && field.fieldDescriptor?.fieldKind === 'message' && field.fieldDescriptor.message}
	{@const { required, optional, shownByDefault } = getFieldsByRequirement(
		field.fieldDescriptor.message
	)}
	{@const hasAnyVisibleNestedField = [
		...required,
		...shownByDefault,
		...optional
	].some(
		(nestedField) =>
			evaluator?.visible(`${fieldPath}.${nestedField.name}`) ?? true
	)}

	{#if !hasAnyVisibleNestedField}
		<!-- All nested fields hidden by conditions, don't render parent -->
	{:else if nestingLevel === 0}
		<div class="group flex w-full flex-wrap text-center">
			<div
				class={cn(
					'space-t-4 relative grow overflow-hidden',
					'rounded-lg border ring-border/20 dark:border-x-0 dark:border-border/20',
					'shadow-b-md'
				)}
				style="background-color: color-mix(in oklab, var(--background) 20%, transparent)"
			>
				{#if shouldShowLabel && field.label}
					<div class="flex items-center justify-between gap-3 p-4 text-left">
						<div class="min-w-0">
							<h4 class="truncate text-sm font-semibold text-foreground">
								{field.label}
								{#if field.required && fieldOptions.requiredIndicator !== false}
									<span class="ml-0.5 text-destructive">*</span>
								{/if}
							</h4>
							{#if shouldShowDescription && (conditionResult.description || field.description)}
								<p class="text-xs font-normal text-muted-foreground">
									{conditionResult.description || field.description}
								</p>
							{/if}
						</div>
						{#if required.length > 0 || optional.length > 0}
							<div class="flex shrink-0 items-center gap-2">
								{#if required.length > 0}
									<span
										class="inline-flex items-center rounded-full bg-primary/10 px-2.5 py-1 text-xs font-medium text-primary"
									>
										{required.length} required
									</span>
								{/if}
								{#if optional.length > 0}
									<span
										class="inline-flex items-center rounded-full bg-muted px-2.5 py-1 text-xs font-medium text-muted-foreground"
									>
										{optional.length} optional
									</span>
								{/if}
							</div>
						{/if}
					</div>
				{/if}
				<div>
					<div
						class={cn(
							'w-full justify-self-center-safe p-4',
							'border-gray-300 dark:border-t dark:border-border/50'
						)}
					>
						{#each required as nestedField (nestedField.name)}
							{#if evaluator?.visible(`${fieldPath}.${nestedField.name}`) ?? true}
								<FormField
									{form}
									field={nestedField}
									parentPath={fieldPath}
									{fieldOptions}
									nestingLevel={nestingLevel + 1}
									{fieldErrors}
								/>
							{/if}
						{/each}

						{#each shownByDefault as nestedField (nestedField.name)}
							{#if evaluator?.visible(`${fieldPath}.${nestedField.name}`) ?? true}
								<FormField
									{form}
									field={nestedField}
									parentPath={fieldPath}
									{fieldOptions}
									nestingLevel={nestingLevel + 1}
									{fieldErrors}
								/>
							{/if}
						{/each}

						{#if required.length > 0 && shownOptionalFields.length > 0}
							<div class="relative">
								<div class="absolute inset-0 flex items-center">
									<div
										class={cn(
											'w-full border-t',
											'border-gray-300 dark:border-border/50'
										)}
									></div>
								</div>
								<div class="relative flex justify-center text-xs uppercase">
									<span class="bg-background px-2 text-muted-foreground"
										>Optional Fields</span
									>
								</div>
							</div>
						{/if}

						{#each shownOptionalFields
							.map((name) => optional.find((f) => f.name === name))
							.filter(Boolean) as nestedField (nestedField?.name)}
							{#if evaluator?.visible(`${fieldPath}.${nestedField?.name}`) ?? true}
								<div
									class={cn(
										'group relative my-6 rounded-lg border border-dashed p-4 transition-colors',
										'border-gray-300 hover:border-gray-400 dark:border-border/30 dark:hover:border-border'
									)}
								>
									<Button
										variant="ghost"
										size="icon"
										class="absolute -top-2 -right-2 h-6 w-6 border border-border bg-background opacity-0 shadow-sm transition-opacity group-hover:opacity-100 hover:text-destructive"
										onclick={() => {
											shownOptionalFields = [...shownOptionalFields].filter(
												(name) => name !== nestedField?.name
											);

											if (nestedField?.name) {
												// Clear field data
												const optionalFieldPath = `${fieldPath}.${nestedField.name}`;
												const optionalProxy = fieldProxy(
													form,
													optionalFieldPath
												);
												optionalProxy.set(undefined);
											}
										}}
									>
										<X class="h-3 w-3" />
									</Button>
									{#if nestedField}
										<FormField
											{form}
											field={nestedField}
											parentPath={fieldPath}
											{fieldOptions}
											nestingLevel={nestingLevel + 1}
											{fieldErrors}
										/>
									{/if}
								</div>
							{/if}
						{/each}
					</div>
					{#if optional.length > 0}
						{@const availableOptionalFields = optional
							.filter((f) => !shownOptionalFields.includes(f.name))
							.map((f) => ({
								value: f.name,
								label: f.label,
								description: f.description
							}))}
						{#if availableOptionalFields.length > 0}
							<Combobox
								options={availableOptionalFields}
								onSelectItem={(value: string) => {
									if (!shownOptionalFields.includes(value)) {
										shownOptionalFields = [...shownOptionalFields, value];
									}
								}}
							>
								{#snippet triggerBtn()}
									<div
										class={cn(
											'w-full rounded-t-none! border-b py-4! text-sm text-foreground/60 dark:text-muted-foreground',
											'border-gray-300 dark:border-border/50',
											buttonVariants({ variant: 'ghost', size: 'sm' })
										)}
										aria-expanded={false}
									>
										<ChevronDown class="mr-auto h-3 w-3" />
										<div class="inline-flex align-bottom">
											<Plus class="mr-1 h-3 w-3" />
											<span
												class="text-xs text-foreground/60 dark:text-muted-foreground"
												>Add field to {field.label || 'section'}</span
											>
										</div>
										<ChevronDown class="ml-auto h-3 w-3" />
									</div>
								{/snippet}
							</Combobox>
						{/if}
					{/if}
				</div>
			</div>
		</div>
	{:else}
		<Collapsible.Root
			bind:open={isOpen}
			class="group mb-6 flex w-full flex-wrap text-center"
		>
			<div
				class={cn(
					'space-t-4 relative grow',
					'border ring-border/20 dark:border-x-0 dark:border-border/20',
					nestingLevel === 1 ? 'shadow-b-md rounded-lg' : 'shadow-b-sm'
				)}
				style="background-color: color-mix(in oklab, var(--background) {40 *
					nestingLevel}%, transparent)"
			>
				<Collapsible.Trigger class="w-full">
					<div
						class={cn(
							'flex cursor-pointer items-center justify-between p-4 text-left transition-colors hover:bg-muted/30',
							nestingLevel === 1
								? isOpen
									? 'rounded-t-lg rounded-b-none px-4'
									: 'rounded-lg'
								: 'rounded-none'
						)}
					>
						<div class="flex min-w-0 grow items-center gap-3">
							<ChevronRight
								class="h-4 w-4 shrink-0 transition-transform {isOpen
									? 'rotate-90'
									: ''}"
							/>
							{#if shouldShowLabel}
								<div class="min-w-0">
									<h4 class="truncate text-sm font-semibold text-foreground">
										{field.label}
										{#if field.required && fieldOptions.requiredIndicator !== false}
											<span class="ml-0.5 text-destructive">*</span>
										{/if}
									</h4>
									{#if shouldShowDescription && (conditionResult.description || field.description)}
										<p
											class="truncate text-xs font-normal text-muted-foreground"
										>
											{conditionResult.description || field.description}
										</p>
									{/if}
								</div>
							{/if}
							<div class="flex grow flex-row-reverse items-center gap-2">
								{#if required.length > 0 || optional.length > 0}
									<div class="flex items-center gap-2">
										{#if required.length > 0}
											<span
												class="inline-flex items-center rounded-full bg-primary/10 px-2.5 py-1 text-xs font-medium text-primary"
											>
												{required.length} required
											</span>
										{/if}
										{#if optional.length > 0}
											<span
												class="inline-flex items-center rounded-full bg-muted px-2.5 py-1 text-xs font-medium text-muted-foreground"
											>
												{optional.length} optional
											</span>
										{/if}
									</div>
								{/if}
							</div>
						</div>
						{#if !shouldShowDescription && field.description}
							<Tooltip.Root>
								<Tooltip.Trigger onclick={(e) => e.stopPropagation()}>
									<Info class="h-3.5 w-3.5 text-muted-foreground" />
								</Tooltip.Trigger>
								<Tooltip.Content>
									<p class="max-w-xs text-sm">{field.description}</p>
								</Tooltip.Content>
							</Tooltip.Root>
						{/if}
					</div>
				</Collapsible.Trigger>

				<Collapsible.Content>
					<div
						class={cn(
							'w-full justify-self-center-safe p-4',
							'border-t border-gray-300 dark:border-border/50'
						)}
					>
						{#each required as nestedField (nestedField.name)}
							{#if evaluator?.visible(`${fieldPath}.${nestedField.name}`) ?? true}
								<FormField
									{form}
									field={nestedField}
									parentPath={fieldPath}
									{fieldOptions}
									nestingLevel={nestingLevel + 1}
									{fieldErrors}
								/>
							{/if}
						{/each}

						{#each shownByDefault as nestedField (nestedField.name)}
							{#if evaluator?.visible(`${fieldPath}.${nestedField.name}`) ?? true}
								<FormField
									{form}
									field={nestedField}
									parentPath={fieldPath}
									{fieldOptions}
									nestingLevel={nestingLevel + 1}
									{fieldErrors}
								/>
							{/if}
						{/each}

						{#if required.length > 0 && shownOptionalFields.length > 0}
							<div class="relative">
								<div class="absolute inset-0 flex items-center">
									<div
										class={cn(
											'w-full border-t',
											'border-gray-300 dark:border-border/50'
										)}
									></div>
								</div>
								<div class="relative flex justify-center text-xs uppercase">
									<span class="bg-background px-2 text-muted-foreground"
										>Optional Fields</span
									>
								</div>
							</div>
						{/if}

						{#each shownOptionalFields
							.map((name) => optional.find((f) => f.name === name))
							.filter(Boolean) as nestedField (nestedField?.name)}
							<div
								class={cn(
									'group relative my-6 rounded-lg border border-dashed p-4 transition-colors',
									'border-gray-300 hover:border-gray-400 dark:border-border/30 dark:hover:border-border'
								)}
							>
								<Button
									variant="ghost"
									size="icon"
									class="absolute -top-2 -right-2 h-6 w-6 border border-border bg-background opacity-0 shadow-sm transition-opacity group-hover:opacity-100 hover:text-destructive"
									onclick={() => {
										shownOptionalFields = [...shownOptionalFields].filter(
											(name) => name !== nestedField?.name
										);
										if (nestedField?.name) {
											// Clear field data
											const optionalFieldPath = `${fieldPath}.${nestedField.name}`;
											const optionalProxy = fieldProxy(form, optionalFieldPath);
											optionalProxy.set(undefined);
										}
									}}
								>
									<X class="h-3 w-3" />
								</Button>
								{#if nestedField}
									<FormField
										{form}
										field={nestedField}
										parentPath={fieldPath}
										{fieldOptions}
										nestingLevel={nestingLevel + 1}
										{fieldErrors}
									/>
								{/if}
							</div>
						{/each}
					</div>
					{#if optional.length > 0}
						{@const availableOptionalFields = optional
							.filter((f) => !shownOptionalFields.includes(f.name))
							.map((f) => ({
								value: f.name,
								label: f.label,
								description: f.description
							}))}
						{#if availableOptionalFields.length > 0}
							<Combobox
								options={availableOptionalFields}
								onSelectItem={(value: string) => {
									if (!shownOptionalFields.includes(value)) {
										shownOptionalFields = [...shownOptionalFields, value];
									}
								}}
							>
								{#snippet triggerBtn()}
									<div
										class={cn(
											nestingLevel === 1 ? 'rounded-t-none!' : 'rounded-none!',
											'w-full border-b py-4! text-sm text-foreground/60 dark:text-muted-foreground',
											'border-gray-300 dark:border-border/50',
											buttonVariants({ variant: 'ghost', size: 'sm' })
										)}
										aria-expanded={false}
									>
										<ChevronDown class="mr-auto h-3 w-3" />
										<div class="inline-flex align-bottom">
											<Plus class="mr-1 h-3 w-3" />
											<span
												class="text-xs text-foreground/60 dark:text-muted-foreground"
												>Add field to {field.label || 'section'}</span
											>
										</div>
										<ChevronDown class="ml-auto h-3 w-3" />
									</div>
								{/snippet}
							</Combobox>
						{/if}
					{/if}
				</Collapsible.Content>
			</div>
		</Collapsible.Root>
	{/if}
{:else}
	<Form.Field
		{form}
		name={fieldPath}
		style={nestingLevel === 1
			? 'padding-inline: calc((var(--spacing) * 4) + 1px);'
			: ''}
		class={cn(
			['checkbox', 'switch'].includes(field.type) ? '' : 'w-full',
			fileUploadConfig ? 'space-y-0' : '',
			field.indented && 'ps-4'
		)}
	>
		<Form.Control>
			{#snippet children({ props })}
				{#if (conditionResult.label || field.label) && shouldShowLabel && field.type !== 'checkbox' && field.type !== 'switch'}
					<div>
						<div class="px-4">
							<div class="flex items-center justify-between">
								<div class="flex items-center gap-2">
									<Form.Label class="text-sm font-medium text-foreground">
										{conditionResult.label || field.label}
									</Form.Label>
									{#if conditionResult.required}
										<span
											class="inline-flex items-center rounded-full bg-destructive/10 px-2 py-0.5 text-xs font-medium text-muted-foreground"
											>Required</span
										>
									{/if}
								</div>
								{#if (conditionResult.description || field.description) && !shouldShowDescription}
									<Tooltip.Root>
										<Tooltip.Trigger>
											<CircleQuestionMark
												class="h-4 w-4 text-muted-foreground transition-colors hover:text-foreground"
											/>
										</Tooltip.Trigger>
										<Tooltip.Content>
											<p class="text-sm">
												{conditionResult.description || field.description}
											</p>
										</Tooltip.Content>
									</Tooltip.Root>
								{/if}
							</div>
						</div>
						{#if fieldOptions.errorPosition === 'inline'}
							<Form.FieldErrors class="text-xs text-destructive" />
						{/if}
					</div>
				{/if}
				{#if shouldShowDescription && !['checkbox', 'switch', 'duration', 'date', 'timestamp'].includes(field.type) && (conditionResult.description || field.description)}
					<Form.Description class="mb-1 flex-1 space-y-1 self-center">
						<div
							class="px-5 text-justify text-xs leading-relaxed text-muted-foreground"
						>
							{conditionResult.description || field.description}
						</div>
					</Form.Description>
				{/if}
				{#if queryConfig}
					<div class={cn(shouldShowDescription ? 'mb-2' : 'mb-4', 'px-4')}>
						<QueryField
							bind:value={$proxy}
							config={queryConfig}
							placeholder={conditionResult.placeholder || field.placeholder}
							disabled={conditionResult.disabled}
							id={props.id}
							multiple={field.type === 'array'}
							filter={conditionResult.props?.filter as {
								key: string;
								values: unknown[];
								action?: 'keep' | 'omit' | 'highlight' | 'disable' | 'custom';
								component?: Component;
							} | null}
							loadingQuery={conditionResult.props?.loadingQuery as {
								isLoading: boolean;
							} | null}
							loadingMessage={conditionResult.props?.loadingMessage as
								string | undefined}
							formData={$formData}
						/>
					</div>
				{:else if fileUploadConfig}
					<div class={cn(shouldShowDescription ? 'mb-2' : 'my-2', 'px-4')}>
						<FileUploadField
							bind:value={$proxy}
							config={fileUploadConfig}
							onchange={(val) => ($proxy = val)}
							id={props.id}
							disabled={conditionResult.disabled}
							placeholder={conditionResult.placeholder || field.placeholder}
						/>
					</div>
				{:else if templateConfig}
					<div class={cn(shouldShowDescription ? 'mb-2' : 'my-2', 'px-4')}>
						<TemplateField
							{...props}
							bind:value={$proxy}
							disabled={conditionResult?.disabled}
							multiple={field.type === 'array'}
							aliases={(conditionResult.props
								?.aliases as typeof templateConfig) ?? templateConfig}
							placeholder={conditionResult.placeholder || field.placeholder}
						/>
					</div>
				{:else if field.type === 'secret'}
					<div class={cn(shouldShowDescription ? 'mb-2' : 'my-2', 'px-4')}>
						<SecretField
							{...props}
							{...field.props ?? {}}
							bind:value={$proxy}
							disabled={conditionResult?.disabled}
							placeholder={conditionResult.placeholder ||
								field.placeholder ||
								`Enter ${(conditionResult.label || field.label)?.toLowerCase()}`}
							{fieldError}
						/>
					</div>
				{:else if ['email', 'text'].includes(field.type!)}
					<div class={cn(shouldShowDescription ? 'mb-2' : 'my-2', 'px-4')}>
						<Input
							{...props}
							type={field.type}
							aria-required={conditionResult.required || props['aria-required']}
							bind:value={$proxy}
							disabled={conditionResult?.disabled ||
								conditionResult?.props?.itemsModifiable === false}
							placeholder={conditionResult.placeholder ||
								field.placeholder ||
								`Enter ${(conditionResult.label || field.label)?.toLowerCase()}`}
							class={cn(
								'pl-4 transition-all focus:ring-2 focus:ring-primary/20',
								fieldError
									? 'border-destructive focus:ring-destructive/20'
									: '',
								conditionResult.disabled && 'cursor-not-allowed bg-muted/50'
							)}
						/>
						{#if field.type === 'email' && $proxy}
							<div class="absolute top-1/2 right-2 -translate-y-1/2">
								<!-- prettier-ignore -->
								{#if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/).test($proxy)}
									<div class="h-2 w-2 rounded-full bg-green-500"></div>
								{/if}
							</div>
						{/if}
					</div>
				{:else if field.type === 'number'}
					<div class={cn(shouldShowDescription ? 'mb-2' : 'my-2', 'px-4')}>
						<Input
							{...props}
							type="number"
							bind:value={$proxy}
							disabled={conditionResult?.disabled ||
								conditionResult?.props?.itemsModifiable === false}
							placeholder={conditionResult.placeholder ||
								field.placeholder ||
								`Enter ${(conditionResult.label || field.label)?.toLowerCase()}`}
							class={cn(
								'transition-all duration-200 focus:ring-2 focus:ring-primary/20',
								fieldError
									? 'border-destructive focus:ring-destructive/20'
									: '',
								(conditionResult?.disabled ||
									conditionResult?.props?.itemsModifiable === false) &&
									'cursor-not-allowed bg-muted/50'
							)}
						/>
					</div>
				{:else if field.type === 'textarea'}
					<div class={cn(shouldShowDescription ? 'mb-2' : 'my-2', 'px-4')}>
						<Textarea
							{...props}
							bind:value={$proxy}
							rows={field.rows || 3}
							disabled={conditionResult?.disabled ||
								conditionResult?.props?.itemsModifiable === false}
							placeholder={conditionResult.placeholder || field.placeholder}
							class={cn(
								'resize-y focus:ring-2 focus:ring-primary/20',
								conditionResult.disabled &&
									'cursor-not-allowed resize-none bg-muted/50'
							)}
						/>
					</div>
				{:else if field.type === 'select' && (conditionResult?.options || field.options)}
					<div class={cn(shouldShowDescription ? 'mb-2' : 'my-2', 'px-4')}>
						<Combobox
							options={renderEnumOptions(
								conditionResult?.options || field.options
							)}
							onSelectItem={(value: string) => {
								clearedByUser = false;
								$proxy = value;
								selectedLabel = value;
							}}
							onDeselectItem={(value: string) => {
								if (value && value.length > 0) {
									clearedByUser = false;
									$proxy = value;
									selectedLabel = value;
								} else {
									clearField();
									selectedLabel = null;
								}
							}}
							value={$proxy}
							disabled={conditionResult?.disabled}
						>
							{#snippet triggerBtn({
								selected
							}: {
								selected?: ComboboxOption | ComboboxOption[];
							})}
								<div
									class={buttonVariants({
										variant: 'outline',
										class: 'w-full justify-between text-muted-foreground'
									})}
									aria-expanded={false}
								>
									<span
										class={cn(
											!$proxy && $proxy !== 0
												? 'text-muted-foreground'
												: 'text-foreground',
											'truncate'
										)}
									>
										{(() => {
											// Display the current value or placeholder
											if (typeof $proxy === 'number' && field.options) {
												const key = Object.entries(field.options).find(
													([_, v]) => v === $proxy
												)?.[0];
												return key || selectedLabel || $proxy;
											}
											return (
												(!Array.isArray(selected)
													? selected?.label
													: undefined) ||
												$proxy ||
												selectedLabel ||
												field.placeholder ||
												`Select ${field.label?.toLowerCase()}`
											);
										})()}
									</span>
								</div>
							{/snippet}
						</Combobox>
					</div>
				{:else if field.type === 'checkbox'}
					<div class={cn(shouldShowDescription ? 'mb-2' : 'my-2', 'px-4')}>
						<label
							class={cn(
								'cursor-pointer',
								conditionResult.disabled && 'cursor-not-allowed'
							)}
							for={props.id}
						>
							<div
								class={cn(
									'group relative rounded-lg border',
									'border-gray-200 dark:border-border/60',
									!conditionResult.disabled &&
										'hover:border-gray-300 dark:hover:border-border',
									'flex items-start gap-3 bg-card p-4 transition-all duration-200',
									conditionResult.disabled
										? 'cursor-not-allowed opacity-60'
										: 'hover:shadow-sm'
								)}
							>
								<Checkbox
									{...props}
									checked={$proxy ?? false}
									onCheckedChange={(checked) => {
										return proxy.set(checked);
									}}
									class="mt-0.5"
									disabled={conditionResult.disabled}
								/>
								<div class="flex-1 space-y-1 self-center">
									<div class="flex items-center gap-2">
										<span class="text-sm leading-none font-medium">
											{field.checkboxLabel ||
												conditionResult.label ||
												field.label}
										</span>
									</div>
									{#if conditionResult.description || field.description}
										<p class="text-xs text-muted-foreground">
											{conditionResult.description || field.description}
										</p>
									{/if}
								</div>
							</div>
						</label>
					</div>
				{:else if field.type === 'switch'}
					<div
						class={cn(
							'group relative rounded-lg border px-4',
							'border-gray-200 dark:border-border/60',
							!conditionResult.disabled &&
								'hover:border-gray-300 dark:hover:border-border',
							'bg-card p-4 transition-all duration-200',
							conditionResult.disabled
								? 'cursor-not-allowed opacity-60'
								: 'hover:shadow-sm',
							shouldShowDescription ? 'mb-2' : 'my-2'
						)}
					>
						<label
							class={cn(
								'flex items-start justify-between gap-4',
								conditionResult.disabled
									? 'cursor-not-allowed'
									: 'cursor-pointer'
							)}
							for={props.id}
						>
							<div class="flex-1 space-y-1">
								<div class="flex items-center gap-2">
									<span class="text-sm leading-none font-medium">
										{field.switchLabel || conditionResult.label || field.label}
									</span>
									{#if conditionResult.required}
										<span
											class="inline-flex items-center rounded-full bg-destructive/10 px-2 py-0.5 text-xs font-medium text-destructive"
											>Required</span
										>
									{/if}
								</div>
								{#if conditionResult.description || field.description}
									<p class="text-xs text-muted-foreground">
										{conditionResult.description || field.description}
									</p>
								{/if}
							</div>
							<Switch
								{...props}
								checked={$proxy ?? false}
								onCheckedChange={(checked) => proxy.set(checked)}
								disabled={conditionResult.disabled}
							/>
						</label>
					</div>
				{:else if field.type === 'array' && field.options}
					<div class={cn(shouldShowDescription ? 'mb-2' : 'my-2', 'px-4')}>
						<Combobox
							options={renderEnumOptions(
								conditionResult.options || field.options
							)}
							multiple={true}
							value={$proxy || []}
							onSelectItem={(values: string[]) => {
								clearedByUser = false;
								$proxy = values;
							}}
							onDeselectItem={(values: string[]) => {
								if (values && values.length > 0) {
									clearedByUser = false;
									$proxy = values;
								} else {
									clearField();
								}
							}}
							disabled={conditionResult.disabled}
						>
							{#snippet triggerBtn()}
								<div
									class={buttonVariants({
										variant: 'outline',
										class: 'w-full justify-between text-muted-foreground'
									})}
									aria-expanded={false}
								>
									<span
										class={cn(
											!$proxy || $proxy.length === 0
												? 'text-muted-foreground'
												: 'text-foreground',
											'truncate'
										)}
									>
										{$proxy && $proxy.length > 0
											? renderEnumOptions(field.options)
													.filter((o) => $proxy.includes(o.value))
													.map((o) => o.label)
													.join(', ')
											: field.placeholder ||
												`Select ${field.label?.toLowerCase()}`}
									</span>
								</div>
							{/snippet}
						</Combobox>
					</div>
				{:else if field.type === 'array'}
					<div
						class={cn(
							'space-y-2 px-4',
							shouldShowDescription ? 'mb-2' : 'my-2'
						)}
					>
						<div class="mb-3 flex items-center justify-between">
							<div class="flex items-center gap-2">
								{#if $proxy && $proxy.length > 0}
									<span
										class="inline-flex items-center rounded-full bg-muted px-2.5 py-1 text-xs font-medium text-muted-foreground"
									>
										{$proxy.length} item{$proxy.length > 1 ? 's' : ''}
									</span>
								{/if}
							</div>
							{#if $proxy && $proxy.length > 1 && !(conditionResult?.disabled || conditionResult?.props?.itemsModifiable === false || conditionResult.required)}
								<Button
									type="button"
									variant="ghost"
									size="sm"
									class="h-7 text-xs hover:bg-destructive/10 hover:text-destructive"
									onclick={clearField}
									disabled={conditionResult.disabled}
								>
									Clear All
								</Button>
							{/if}
						</div>

						{#if $proxy && $proxy.length > 0}
							<div class="rounded-lg border border-border bg-card">
								<div class="divide-y divide-border">
									{#each $proxy || [] as _f, index (index)}
										<div
											class="group relative flex items-stretch transition-colors hover:bg-muted/30"
										>
											<div
												class="flex shrink-0 items-center px-2.5 text-muted-foreground"
											>
												<span class="text-xs font-medium">{index + 1}</span>
											</div>
											<div class="min-w-0 flex-1 px-1 py-3">
												{#if field?.fieldDescriptor?.message}
													{@const fields = getFieldsWithOptions(
														field.fieldDescriptor.message, // OBJECT MESSAGE
														`${fieldPath}[${index}]`
													)}
													{#each fields as nestedField (nestedField.name)}
														{@const modifiedField = (() => {
															const slots = conditionResult.props
																?.allowedItems as ProfileSlot[] | undefined;
															const slot = slots?.[index];
															if (!slot) return nestedField;
															const name = nestedField.name;
															return {
																...nestedField,
																disabled:
																	nestedField.disabled ||
																	!slot.modifiable ||
																	name === 'attributeType' ||
																	(name === 'oid' &&
																		slot.attributeType !==
																			'SAN_ATTR_TYPE_HW_MODULE'),
																required:
																	name === 'attributeValue'
																		? slot.required === true
																		: nestedField.required
															};
														})()}
														<FormField
															{form}
															field={modifiedField}
															parentPath={`${fieldPath}[${index}]`}
															{fieldOptions}
															nestingLevel={nestingLevel + 1}
															{fieldErrors}
														/>
													{/each}
												{:else if field.child}
													{@const childConditionResult = evaluator?.result(
														`${fieldPath}[${index}]`
													)}
													{#if childConditionResult?.visible !== false}
														<FormField
															{form}
															field={{
																// ARRAY
																...field.child,
																name: `[${index}]`,
																label: '',
																placeholder:
																	childConditionResult?.placeholder ||
																	`Enter ${field.label?.toLowerCase()}`,
																disabled:
																	childConditionResult?.disabled ||
																	field.child.disabled,
																required:
																	childConditionResult?.required ||
																	field.child.required
															}}
															parentPath={fieldPath}
															{fieldOptions}
															nestingLevel={nestingLevel + 1}
															{fieldErrors}
														/>
													{/if}
												{:else}
													<Input
														type="text"
														bind:value={$proxy[index]}
														placeholder={`Enter ${field.label?.toLowerCase()}`}
														class="w-full"
														disabled={conditionResult?.disabled ||
															conditionResult?.props?.itemsModifiable === false}
													/>
												{/if}
											</div>
											<div
												class="flex shrink-0 items-center gap-1 px-2 opacity-0 transition-opacity group-hover:opacity-100"
											>
												{#if index > 0 && conditionResult.props?.itemsModifiable !== false}
													<Button
														type="button"
														variant="ghost"
														size="icon"
														class="h-6 w-6"
														onclick={() => {
															const newArray = [...$proxy];
															[newArray[index - 1], newArray[index]] = [
																newArray[index],
																newArray[index - 1]
															];
															$proxy = newArray;
														}}
														disabled={conditionResult.disabled}
													>
														<ChevronUp class="h-3 w-3" />
													</Button>
												{/if}
												{#if index < $proxy.length - 1 && conditionResult.props?.itemsModifiable !== false}
													<Button
														type="button"
														variant="ghost"
														size="icon"
														class="h-6 w-6"
														onclick={() => {
															const newArray = [...$proxy];
															[newArray[index], newArray[index + 1]] = [
																newArray[index + 1],
																newArray[index]
															];
															$proxy = newArray;
														}}
														disabled={conditionResult.disabled}
													>
														<ChevronDown class="h-3 w-3" />
													</Button>
												{/if}
												{#if conditionResult.props?.itemsModifiable !== false}
													<Button
														type="button"
														variant="ghost"
														size="icon"
														class="h-6 w-6 hover:text-destructive"
														onclick={() => {
															const newArray = [
																...$proxy.filter(
																	(_: unknown, i: number) => i !== index
																)
															];
															if (_.isEmpty(newArray)) {
																clearField();
															} else {
																$proxy = newArray;
															}
														}}
														disabled={conditionResult.disabled}
													>
														<X class="h-3 w-3" />
													</Button>
												{/if}
											</div>
										</div>
									{/each}
								</div>
							</div>
						{:else}
							{@const canAdd = (() => {
								if (!conditionResult.props?.allowedItems) return true;
								if (conditionResult.props?.itemsModifiable === false)
									return false;
								return true; // Can always add the first item if modifiable
							})()}
							<div
								class={cn(
									'border-gray-300 dark:border-border/50',
									'rounded-lg border border-dashed bg-muted/10 p-8 text-center'
								)}
							>
								<p class="mb-3 text-sm text-muted-foreground">
									No {field.label?.toLowerCase()} added yet
								</p>
								{#if canAdd}
									<Button
										type="button"
										variant="outline"
										size="sm"
										onclick={() => {
											const defaultValue =
												field?.defaultItemValue ||
												(field?.child
													? field.child.defaultValue
													: field.defaultValue) ||
												'';
											// Deep clone using default so we dont ref same object
											const clonedValue =
												typeof defaultValue === 'object' &&
												defaultValue !== null
													? structuredClone(defaultValue)
													: defaultValue;
											$proxy = [...($proxy || []), clonedValue];
										}}
									>
										<Plus />
									</Button>
								{/if}
							</div>
						{/if}

						{#if $proxy && $proxy.length > 0 && conditionResult.props?.itemsModifiable !== false && (!(conditionResult.props?.allowedItems as unknown[] | undefined) || $proxy.length < (conditionResult.props!.allowedItems as unknown[]).length)}
							<Button
								type="button"
								variant="ghost"
								size="sm"
								class="w-full"
								onclick={() => {
									const defaultValue =
										field?.defaultItemValue ||
										(field?.child
											? field.child.defaultValue
											: field.defaultValue) ||
										'';
									// ADD A ITEM TO THE ARRAY FIELD BY PRESSING THE + BUTTON
									const clonedValue =
										typeof defaultValue === 'object' && defaultValue !== null
											? structuredClone(defaultValue)
											: defaultValue;
									$proxy = [...($proxy || []), clonedValue];
								}}
							>
								<Plus class="h-3.5 w-3.5" />
							</Button>
						{/if}
					</div>
				{:else if field.type === 'duration'}
					<div class={cn(shouldShowDescription ? 'mb-2' : 'my-2')}>
						<DurationField
							bind:value={$proxy}
							id={props.id}
							disabled={conditionResult.disabled}
							placeholder={conditionResult.placeholder ||
								field.placeholder ||
								'Enter duration'}
							required={conditionResult.required}
							referenceDate={conditionResult.props
								?.referenceDate as Date | null}
							description={shouldShowDescription
								? conditionResult.description || field.description
								: undefined}
						/>
					</div>
				{:else if ['date', 'timestamp'].includes(field.type)}
					<div class={cn(shouldShowDescription ? 'mb-2' : 'my-2')}>
						<DateField
							bind:value={$proxy}
							id={props.id}
							disabled={conditionResult.disabled}
							placeholder={conditionResult.placeholder ||
								field.placeholder ||
								'Enter date'}
							required={conditionResult.required}
							includeTime={field.type === 'timestamp'}
							description={shouldShowDescription
								? conditionResult.description || field.description
								: undefined}
						/>
					</div>
				{:else}
					<div class="px-4">
						<Input
							disabled={conditionResult?.disabled ||
								conditionResult?.props?.itemsModifiable === false}
							{...props}
							type="text"
							bind:value={$proxy}
						/>
					</div>
				{/if}
			{/snippet}
		</Form.Control>
		{#if fieldActionConfig}
			<div class="mt-2 flex w-full justify-start px-4">
				<Button
					variant="outline"
					disabled={conditionResult.disabled}
					onclick={() => {
						fieldActionConfig.action({ ...$formData });
					}}>{fieldActionConfig.label}</Button
				>
			</div>
		{/if}

		<!-- Note: This is a good reference https://formsnap.dev/docs/components/field-errors -->
		<Form.FieldErrors class="px-4">
			{#snippet children({ errors, errorProps })}
				{@const allErrors = conditionalValidationError
					? [...errors, conditionalValidationError]
					: errors}
				{#if allErrors.length > 0}
					<div
						class="flex flex-row items-start gap-2 rounded-md bg-destructive/10 p-2 text-xs text-destructive"
					>
						<CircleAlert class="mt-0.5 h-3.5 w-3.5 shrink-0" />
						<div class="flex flex-col">
							{#each allErrors as err, i (i)}
								<span style="font-medium" {...errorProps}>{err}</span>
							{/each}
						</div>
					</div>
				{/if}
			{/snippet}
		</Form.FieldErrors>
	</Form.Field>
{/if}
