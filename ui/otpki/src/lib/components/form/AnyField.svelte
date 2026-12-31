<script lang="ts">
	import type { DescMessage } from '@bufbuild/protobuf';
	import * as _ from 'lodash-es';
	import { untrack } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import type { SuperForm } from 'sveltekit-superforms';
	import { fieldProxy } from 'sveltekit-superforms';

	import type {
		AnySchemas,
		FormFieldConfig,
		FormOptions
	} from '#lib/types/components/form.svelte';
	import { useAdvancedVisibility } from '#lib/utils/form-advanced';
	import { generateFormFields } from '#lib/utils/protobuf-forms';

	import FormField from './FormField.svelte';
	import FormFieldGroup from './FormFieldGroup.svelte';

	interface Props {
		form: SuperForm<Record<string, unknown>>;
		fieldPath: string;
		resolve: (
			formData: Record<string, unknown>
		) => DescMessage | AnySchemas | undefined;
		disabled?: boolean;
		fieldError?: string;
		fieldOptions?: FormOptions;
		nestingLevel?: number;
	}

	let {
		form,
		fieldPath,
		resolve,
		disabled,
		fieldError,
		fieldOptions = {},
		nestingLevel = 0
	}: Props = $props();

	let { form: formData } = form;
	const advancedVisible = useAdvancedVisibility();

	// Resolve the inner message schema
	const resolved = $derived(resolve({ ...$formData, _fieldPath: fieldPath }));
	const formSchema = $derived(
		_.get(resolved, 'formSchema', resolved) as DescMessage | undefined
	);

	// Variants can carry their own field options — merge them over the
	// form's so same-named nested paths resolve to the selected variant
	const scopedFieldOptions = $derived.by((): FormOptions => {
		const inner = _.get(resolved, 'fieldOptions') as FormOptions | undefined;
		if (!inner) return fieldOptions;
		return {
			...fieldOptions,
			...inner,
			exclude: [
				...(fieldOptions.exclude ?? []),
				...(inner.exclude ?? []).map((name) => `${fieldPath}.${name}`)
			],
			labelMap: { ...fieldOptions.labelMap, ...inner.labelMap },
			fieldConfigs: { ...fieldOptions.fieldConfigs, ...inner.fieldConfigs },
			queryFields: { ...fieldOptions.queryFields, ...inner.queryFields },
			fileUploadFields: {
				...fieldOptions.fileUploadFields,
				...inner.fileUploadFields
			},
			templateFields: {
				...fieldOptions.templateFields,
				...inner.templateFields
			},
			componentMap: { ...fieldOptions.componentMap, ...inner.componentMap },
			fieldActions: { ...fieldOptions.fieldActions, ...inner.fieldActions },
			anyFields: { ...fieldOptions.anyFields, ...inner.anyFields },
			fieldGroups: [
				...(fieldOptions.fieldGroups ?? []),
				...(inner.fieldGroups ?? [])
			]
		};
	});

	// Generate FormFieldConfigs from the resolved schema. Variant extraFields
	// are form-only controls (leaf names under fieldPath) — taken from the
	// resolved variant's own options, not the merged scope, so top-level form
	// extras never render inside the Any.
	const fields = $derived.by(() => {
		if (!formSchema) return [];
		const variantExtras =
			(_.get(resolved, 'fieldOptions.extraFields') as
				FormFieldConfig[] | undefined) ?? [];
		return [
			...generateFormFields(formSchema, scopedFieldOptions, fieldPath),
			...variantExtras
		].map((f) => ({ ...f, disabled: disabled || f.disabled }));
	});

	// Group entries must be full paths (providerConfig.foo) — same convention
	// as the contribution's other maps. Only groups referencing this Any's
	// fields apply here, so a parent's top-level groups can't absorb nested
	// fields that happen to share a name.
	const organizedFields = $derived.by(() => {
		const prefix = `${fieldPath}.`;
		const groups = (scopedFieldOptions.fieldGroups ?? []).filter((group) =>
			group.fields.some((name) => name.startsWith(prefix))
		);
		if (groups.length === 0) {
			return { ungrouped: fields, groups: [] };
		}
		const bareName = (name: string) =>
			name.startsWith(prefix) ? name.slice(prefix.length) : name;

		const fieldInGroup = new SvelteSet<string>();
		const groupsWithFields = groups
			.map((group) => {
				const fieldOrderMap = new Map(
					group.fields.map((name, idx) => [bareName(name), idx])
				);
				const groupFields = _.sortBy(
					fields.filter((field) => {
						const isInGroup = fieldOrderMap.has(field.name);
						if (isInGroup) fieldInGroup.add(field.name);
						return isInGroup;
					}),
					(field) => fieldOrderMap.get(field.name)
				);
				return { group, fields: groupFields };
			})
			.filter((g) => g.fields.length > 0);

		return {
			ungrouped: fields.filter((field) => !fieldInGroup.has(field.name)),
			groups: groupsWithFields
		};
	});

	// Proxy for the field value at fieldPath
	const proxy = $derived(fieldProxy(form, fieldPath));

	let lastTypeName = $state<string | undefined>(undefined);

	// Compute the typeUrl from resolved schema
	const typeUrl = $derived(
		formSchema?.typeName
			? `type.googleapis.com/${formSchema.typeName}`
			: undefined
	);

	// Reset field data when the resolved schema changes
	$effect(() => {
		const typeName = formSchema?.typeName;
		if (typeName === lastTypeName) return;

		const currentData = untrack(() => $proxy);

		if (lastTypeName !== undefined) {
			// Discriminant changed — clear old fields
			$proxy = typeUrl ? { '@type': typeUrl } : undefined;
		} else if (
			currentData &&
			typeof currentData === 'object' &&
			'@type' in (currentData as Record<string, unknown>)
		) {
			// Edit mode — keep data as-is (including @type)
		} else {
			// First render — initialize with @type, preserving values already
			// written (e.g. foreign defaults applied before this field mounted)
			const rest =
				currentData && typeof currentData === 'object'
					? (currentData as Record<string, unknown>)
					: {};
			$proxy = typeUrl ? { '@type': typeUrl, ...rest } : undefined;
		}

		lastTypeName = typeName;
	});

	// Guard @type — restore it if stripped by form internals
	$effect(() => {
		if (!typeUrl) return;
		const data = $proxy;
		if (
			data &&
			typeof data === 'object' &&
			!('@type' in (data as Record<string, unknown>))
		) {
			$proxy = { '@type': typeUrl, ...(data as Record<string, unknown>) };
		}
	});
</script>

{#if fieldError}
	<div class="text-sm text-red-600" data-form-err>{fieldError}</div>
{/if}

{#if !formSchema || fields.length === 0}
	<div class="px-4 text-sm text-muted-foreground">
		No additional configuration is required.
	</div>
{:else}
	{#each organizedFields.groups as { group, fields: groupFields } (group.id)}
		<FormFieldGroup
			{form}
			{group}
			fields={groupFields}
			parentPath={fieldPath}
			fieldOptions={scopedFieldOptions}
			{nestingLevel}
		/>
	{/each}
	{#each organizedFields.ungrouped.filter((f) => !f.advanced || f.required || advancedVisible()) as f (f.name)}
		<FormField
			{form}
			field={f}
			parentPath={fieldPath}
			fieldOptions={scopedFieldOptions}
			{nestingLevel}
		/>
	{/each}
{/if}
