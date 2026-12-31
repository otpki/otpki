import type { DescMessage, DescMethodUnary, Message } from '@bufbuild/protobuf';
import type { ZodValidationSchema } from 'sveltekit-superforms/adapters';

import type {
	AnySchemas,
	FormOptions
} from '#lib/types/components/form.svelte';

// Config for listing existing entities (pickers, foreign-key queries)
export interface EntityListConfig {
	method: DescMethodUnary;
	requestSchema: DescMessage;
	listItemSchema: DescMessage;
	valueField: string; // Field on the item used as the value (usually 'id')
	labelField: string; // Field shown to users (usually 'name')
	descriptionField?: string;
}

// Everything the UI needs to create/edit/list one PKI entity. The standalone
// forms, wizard steps, and future surfaces all consume the same descriptor so
// field/schema/API changes propagate from a single source of truth: the
// generated protobuf descriptors.
export interface EntityDescriptor {
	key: string; // Stable identifier, e.g. 'certificateAuthority'
	entityName: string; // 'Certificate Authority'
	entityNameShort: string; // 'CA'
	listRoute: string; // '/certificate-authorities'
	editRoute?: (id: string) => string;

	// Data model + validation
	formFieldSchema: DescMessage;
	zodSchema: (mode: 'create' | 'update') => ZodValidationSchema;

	// RPCs
	createMethod?: DescMethodUnary;
	createRequestSchema?: DescMessage;
	updateMethod?: DescMethodUnary;
	updateRequestSchema?: DescMessage;
	getMethod?: DescMethodUnary;

	dataExtractor?: (response: unknown) => Message;
	transformFormData?: (
		formData: Record<string, unknown>
	) => Record<string, unknown> | Promise<Record<string, unknown>>;
	invalidateQueries?: { create?: string[]; update?: string[] };
	createInitialValues?: Record<string, unknown>;

	// Field options live behind a function: provider/plugin merges and
	// mode-dependent configs are evaluated fresh per consumer.
	buildFieldOptions: (ctx: { mode: 'create' | 'update' }) => FormOptions;

	list?: EntityListConfig;
	resultId?: (data: unknown) => string | undefined;
	resultLabel?: (data: unknown) => string | undefined;
}

// Groups/fields inside a provider-config Any variant that hide in simple
// mode. Groups match contributed FieldGroup ids; fields are full paths like
// 'providerConfig.keyUsageCritical'.
export interface AdvancedProviderMarking {
	groups: string[];
	fields: string[];
}

type AnyFieldResolver = (
	formData: Record<string, unknown>
) => AnySchemas | undefined;

// Wrap an `anyFields` resolver so the selected provider variant's contributed
// groups/fields are marked advanced — lets descriptors choose what hides in
// simple mode without editing generated plugin sources.
export function withAdvancedProviderOptions(
	resolve: AnyFieldResolver,
	marking: AdvancedProviderMarking
): AnyFieldResolver {
	return (formData) => {
		const schemas = resolve(formData);
		const fieldOptions = schemas?.fieldOptions;
		if (!schemas || !fieldOptions) return schemas;
		return {
			...schemas,
			fieldOptions: {
				...fieldOptions,
				fieldGroups: fieldOptions.fieldGroups?.map((group) =>
					marking.groups.includes(group.id)
						? { ...group, advanced: true }
						: group
				),
				fieldConfigs: {
					...fieldOptions.fieldConfigs,
					...advancedFieldMarkers(marking.fields, fieldOptions.fieldConfigs)
				}
			}
		};
	};
}

// `{path: {advanced: true, ...existing}}` entries to spread into a
// descriptor's top-level fieldConfigs. Nested advanced marks must appear at
// top level too — MutationForm scans fieldConfigs to detect whether the form
// has advanced content and to auto-reveal it on significant values/errors.
// The Any variant's own fieldConfigs still win for actual rendering.
export function advancedFieldMarkers(
	paths: string[],
	existing?: FormOptions['fieldConfigs']
): FormOptions['fieldConfigs'] {
	return Object.fromEntries(
		paths.map((path) => [path, { ...existing?.[path], advanced: true }])
	);
}

const RECORD_KEYS = [
	'labelMap',
	'fieldConfigs',
	'queryFields',
	'conditionsMap',
	'componentMap',
	'anyFields',
	'templateFields',
	'fileUploadFields',
	'fieldActions'
] as const;

const CONCAT_KEYS = [
	'exclude',
	'include',
	'shownOptionalFields',
	'skipLabels'
] as const;

// Merge per-context overrides (wizard step, embedded variant) over a
// descriptor's base options. Record maps merge key-wise; path lists concat;
// everything else (fieldGroups, fieldOrder, scalars) is replaced by override.
export function mergeFieldOptions(
	base: FormOptions,
	override?: FormOptions
): FormOptions {
	if (!override) return base;
	const merged: FormOptions = { ...base, ...override };
	for (const key of RECORD_KEYS) {
		if (base[key] || override[key]) {
			(merged as Record<string, unknown>)[key] = {
				...(base[key] as Record<string, unknown>),
				...(override[key] as Record<string, unknown>)
			};
		}
	}
	for (const key of CONCAT_KEYS) {
		if (base[key] || override[key]) {
			(merged as Record<string, unknown>)[key] = [
				...(base[key] ?? []),
				...(override[key] ?? [])
			];
		}
	}
	return merged;
}
