<script lang="ts">
	import { ChevronRight } from '@lucide/svelte';
	import { slide } from 'svelte/transition';
	import type { SuperForm } from 'sveltekit-superforms';

	import * as Card from '#lib/components/shadcn/ui/card';
	import * as Collapsible from '#lib/components/shadcn/ui/collapsible';
	import type {
		FieldGroup,
		FormFieldConfig,
		FormOptions
	} from '#lib/types/components/form.svelte';
	import { useAdvancedVisibility } from '#lib/utils/form-advanced';
	import { useConditionEvaluator } from '#lib/utils/form-conditions';
	import {
		checkPathInArr,
		checkPathInObj,
		hasSignificantValue
	} from '#lib/utils/protobuf-forms';
	import { cn } from '#lib/utils/shadcn';
	import { getFieldValue } from '#lib/utils/zod-conditions';

	import FormField from './FormField.svelte';

	interface Props {
		form: SuperForm<Record<string, unknown>>;
		group: FieldGroup;
		fields: FormFieldConfig[];
		fieldOptions?: FormOptions;
		fieldErrors?: Record<string, string>;
		validationAttempt?: number;
		parentPath?: string;
		nestingLevel?: number;
	}

	let {
		form,
		group,
		fields,
		fieldOptions = {},
		fieldErrors = {},
		validationAttempt = 0,
		parentPath,
		nestingLevel
	}: Props = $props();

	const evaluator = useConditionEvaluator();
	const advancedVisible = useAdvancedVisibility();
	const showAdvanced = $derived(advancedVisible());
	const { form: formData, allErrors } = form;

	// Group field entries may be bare names or full paths — normalize both to
	// full form paths (resolvePath) and bare nested names (bareName)
	const pathPrefix = $derived(parentPath ? `${parentPath}.` : undefined);
	function resolvePath(name: string): string {
		return pathPrefix && !name.startsWith(pathPrefix)
			? `${pathPrefix}${name}`
			: name;
	}
	function bareName(name: string): string {
		return pathPrefix && name.startsWith(pathPrefix)
			? name.slice(pathPrefix.length)
			: name;
	}

	// Required fields or loaded values must not hide collapsed
	let isOpen = $state(
		group.defaultExpanded !== false ||
			fields.some((field) => field.required) ||
			(fieldOptions.editMode === true &&
				group.fields.some((name) =>
					hasSignificantValue(getFieldValue($formData, resolvePath(name)))
				))
	);

	const groupFieldPaths = $derived.by(() => {
		const paths = group.fields.map(resolvePath);
		for (const name of group.fields) {
			const componentConfig = checkPathInObj(fieldOptions.componentMap, name);
			for (const value of Object.values(componentConfig?.props ?? {})) {
				if (typeof value === 'string') paths.push(resolvePath(value));
			}
		}
		return paths;
	});

	const hasGroupError = $derived.by(() => {
		const groupPatterns = groupFieldPaths.map((field) => `${field}.*`);
		const errorPaths = [
			...$allErrors.map((error) => error.path),
			...Object.keys(fieldErrors)
		];
		return errorPaths.some((path) => checkPathInArr(groupPatterns, path));
	});

	$effect(() => {
		void validationAttempt;
		if (group.collapsible && hasGroupError) {
			isOpen = true;
		}
	});

	// Check if a field is visible based on config and conditions
	function isFieldVisible(field: FormFieldConfig): boolean {
		if (field.visible === false) return false;
		const fieldPath =
			group.fields?.find(
				(gf) => gf === field.name || gf.endsWith('.' + field.name)
			) || field.name;
		return evaluator?.visible(resolvePath(fieldPath)) ?? true;
	}

	const visibleFields = $derived.by(() => {
		return fields.filter(
			(field) =>
				isFieldVisible(field) &&
				// Required fields always stay reachable, even when marked advanced
				(!field.advanced || field.required || showAdvanced)
		);
	});

	// Count of visible fields
	const visibleFieldCount = $derived(visibleFields.length);

	// Don't render the group if no fields are visible, or if the whole group
	// is advanced-gated and the toggle is off. A group containing a required
	// field always renders so a misconfiguration can't deadlock the form.
	const shouldRenderGroup = $derived(
		visibleFieldCount > 0 &&
			(!group.advanced || showAdvanced || fields.some((f) => f.required))
	);

	// Check if this group has exclusive field sets
	const hasExclusiveGroups = $derived(
		group.exclusiveGroups && group.exclusiveGroups.length > 1
	);

	// Get exclusive field groups
	const exclusiveFieldSets = $derived.by(() => {
		if (!group.exclusiveGroups) return null;

		return group.exclusiveGroups
			.map((fieldNames) => {
				const groupFields = fieldNames
					.map((name) => fields.find((f) => f.name === bareName(name)))
					.filter(
						(f): f is FormFieldConfig => f !== undefined && isFieldVisible(f)
					);
				return groupFields;
			})
			.filter((set) => set.length > 0);
	});

	// Fields not in any exclusive group
	const nonExclusiveFields = $derived.by(() => {
		if (!group.exclusiveGroups) return visibleFields;

		const exclusiveFieldNames = group.exclusiveGroups.flat().map(bareName);
		return visibleFields.filter((f) => !exclusiveFieldNames.includes(f.name));
	});
</script>

{#if shouldRenderGroup}
	{#if group.collapsible}
		<Collapsible.Root bind:open={isOpen} class="w-full">
			<Card.Root class="w-full gap-4 overflow-hidden border py-0 shadow-sm">
				<Collapsible.Trigger class="w-full text-left">
					<Card.Header
						class="cursor-pointer bg-muted/20 pt-6 pb-4 transition-colors hover:bg-muted/30"
					>
						<div class="flex items-center justify-between">
							<div class="flex items-center gap-2">
								<ChevronRight
									class={cn(
										'h-4 w-4 text-muted-foreground transition-transform duration-200',
										isOpen ? 'rotate-90' : ''
									)}
								/>
								<div class="space-y-1">
									<h3 class="text-sm leading-none font-semibold tracking-tight">
										{group.label}
									</h3>
									{#if group.description}
										<p class="text-xs text-muted-foreground">
											{group.description}
										</p>
									{/if}
								</div>
							</div>
							<div class="flex items-center gap-2">
								{#if group.advanced}
									<span
										class="rounded-full bg-muted px-2 py-0.5 text-xs font-medium text-muted-foreground"
										>Advanced</span
									>
								{/if}
								<span class="text-xs text-muted-foreground">
									{visibleFieldCount} field{visibleFieldCount !== 1 ? 's' : ''}
								</span>
							</div>
						</div>
					</Card.Header>
				</Collapsible.Trigger>

				<Collapsible.Content>
					<div transition:slide={{ duration: 200 }}>
						<Card.Content class="space-y-4 pb-4">
							{#if hasExclusiveGroups && exclusiveFieldSets}
								{#each nonExclusiveFields as field, i (i)}
									<FormField
										{form}
										{field}
										{fieldOptions}
										{fieldErrors}
										{parentPath}
										{nestingLevel}
									/>
								{/each}
								{#each exclusiveFieldSets as fieldSet, i (i)}
									{#if i > 0}
										<div class="flex items-center gap-3 py-2">
											<div class="h-px flex-1 bg-border"></div>
											<span
												class="text-xs font-medium tracking-wide text-muted-foreground uppercase"
												>or</span
											>
											<div class="h-px flex-1 bg-border"></div>
										</div>
									{/if}
									{#each fieldSet as field, i (i)}
										<FormField
											{form}
											{field}
											{fieldOptions}
											{fieldErrors}
											{parentPath}
											{nestingLevel}
										/>
									{/each}
								{/each}
							{:else}
								{#each visibleFields as field, i (i)}
									<FormField
										{form}
										{field}
										{fieldOptions}
										{fieldErrors}
										{parentPath}
										{nestingLevel}
									/>
								{/each}
							{/if}
						</Card.Content>
					</div>
				</Collapsible.Content>
			</Card.Root>
		</Collapsible.Root>
	{:else}
		{@const hasHeader = !!(group.label || group.description || group.advanced)}
		<Card.Root class="w-full gap-4 overflow-hidden border py-0 shadow-sm">
			{#if hasHeader}
				<Card.Header class="bg-muted/10 py-6">
					{#if group.label}
						<div class="flex items-center gap-2">
							<h3 class="text-sm leading-none font-semibold tracking-tight">
								{group.label}
							</h3>
							{#if group.advanced}
								<span
									class="rounded-full bg-muted px-2 py-0.5 text-xs font-medium text-muted-foreground"
									>Advanced</span
								>
							{/if}
						</div>
					{/if}
					{#if group.description}
						<p class="mt-1 text-xs text-muted-foreground">
							{group.description}
						</p>
					{/if}
				</Card.Header>
			{/if}
			<Card.Content class={cn('space-y-4 pb-4', !hasHeader && 'pt-4')}>
				{#if hasExclusiveGroups && exclusiveFieldSets}
					{#each nonExclusiveFields as field, i (i)}
						<FormField
							{form}
							{field}
							{fieldOptions}
							{fieldErrors}
							{parentPath}
							{nestingLevel}
						/>
					{/each}
					{#each exclusiveFieldSets as fieldSet, i (i)}
						{#if i > 0}
							<div class="flex items-center gap-3 py-2">
								<div class="h-px flex-1 bg-border"></div>
								<span
									class="text-xs font-medium tracking-wide text-muted-foreground uppercase"
									>or</span
								>
								<div class="h-px flex-1 bg-border"></div>
							</div>
						{/if}
						{#each fieldSet as field, i (i)}
							<FormField
								{form}
								{field}
								{fieldOptions}
								{fieldErrors}
								{parentPath}
								{nestingLevel}
							/>
						{/each}
					{/each}
				{:else}
					{#each visibleFields as field, i (i)}
						<FormField
							{form}
							{field}
							{fieldOptions}
							{fieldErrors}
							{parentPath}
							{nestingLevel}
						/>
					{/each}
				{/if}
			</Card.Content>
		</Card.Root>
	{/if}
{/if}
