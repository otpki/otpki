<script lang="ts" generics="I extends DescMessage, O extends DescMessage">
	import type {
		DescField,
		DescMessage,
		DescMethodUnary,
		JsonValue,
		MessageInitShape
	} from '@bufbuild/protobuf';
	import {
		create,
		fromJson,
		getOption,
		hasOption,
		type MessageShape,
		toJson
	} from '@bufbuild/protobuf';
	import {
		type Any,
		AnySchema,
		FeatureSet_FieldPresence
	} from '@bufbuild/protobuf/wkt';
	import { CircleAlert } from '@lucide/svelte';
	import * as _ from 'lodash-es';
	import type { Snippet } from 'svelte';
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import { toast } from 'svelte-sonner';
	import { defaults, type SuperForm, superForm } from 'sveltekit-superforms';
	import type { ZodValidationSchema } from 'sveltekit-superforms/adapters';
	import { zod4, zod4Client as zodClient } from 'sveltekit-superforms/adapters';
	import * as z from 'zod/v4';

	import { registry } from '#gen/registry';
	import * as Alert from '#lib/components/shadcn/ui/alert';
	import * as Card from '#lib/components/shadcn/ui/card';
	import * as Form from '#lib/components/shadcn/ui/form';
	import { Label } from '#lib/components/shadcn/ui/label';
	import { Separator } from '#lib/components/shadcn/ui/separator';
	import { Switch } from '#lib/components/shadcn/ui/switch';
	import { createMutation, useQueryClient } from '#lib/pki-query';
	import {
		AlertDialog,
		AlertDialogAction,
		AlertDialogCancel,
		AlertDialogContent,
		AlertDialogDescription,
		AlertDialogFooter,
		AlertDialogHeader,
		AlertDialogTitle
	} from '#lib/shadcn/alert-dialog';
	import type {
		AnySchemas,
		FieldConditionFn,
		FormOptions
	} from '#lib/types/components/form.svelte';
	import {
		getPubErrorMessage,
		parseConnectError
	} from '#lib/utils/connect-errors';
	import { provideAdvancedVisibility } from '#lib/utils/form-advanced';
	import { provideConditionEvaluator } from '#lib/utils/form-conditions';
	import { formUpdateMask } from '#lib/utils/form-update-mask';
	import { protobufBytesJSON } from '#lib/utils/protobuf-bytes';
	import {
		generateFormFields,
		hasSignificantValue,
		messageToPlainData
	} from '#lib/utils/protobuf-forms';
	import { cn } from '#lib/utils/shadcn';
	import {
		applyValidationIssues,
		createConditionalSchema,
		getFieldValue
	} from '#lib/utils/zod-conditions';
	import { property } from '#proto/openapiv3/annotations_pb';

	import FormField from './FormField.svelte';
	import FormFieldGroup from './FormFieldGroup.svelte';

	interface Props {
		method: DescMethodUnary<I, O>;
		requestSchema: I;
		zodSchema: ZodValidationSchema;
		formFieldSchema?: DescMessage;
		fieldOptions?: FormOptions;
		onSuccess?: (data: MessageShape<O>) => void;
		onError?: (error: Error) => void;
		submitLabel?: string;
		invalidateQueries?: string[];
		transformFormData?: (
			formData: Record<string, unknown>,
			changedPaths?: string[]
		) => MessageInitShape<I> | Promise<MessageInitShape<I>>;
		class?: string;
		title?: string;
		description?: string;
		onCancel?: () => void;
		successMessage?: string;
		successDescription?: string;
		showToasts?: boolean;
		form?: SuperForm<Record<string, unknown>>; // for binding to a form reference
		initialValues?: MessageInitShape<DescMessage>; // for applying to initial form data (like an edit form)
		// Whether the form edits a loaded entity. In edit mode, foreign defaults
		// must not overwrite fields that still hold their loaded values. Create
		// forms may pass seed initialValues; those must NOT enable edit mode.
		editMode?: boolean;
		useTransformedUpdateMask?: boolean;
		showWarning?: (formData: Record<string, unknown>) => string;
		footerActions?: Snippet<
			// rendered next to submit button for out of band ops like "testing configuration"
			[
				{
					formData: Record<string, unknown>;
					getTransformedFormData: () => Promise<Record<string, unknown>>;
				}
			]
		>;
	}

	let {
		title,
		description,
		class: className,
		method,
		requestSchema,
		zodSchema,
		formFieldSchema,
		fieldOptions = {},
		onSuccess,
		onError,
		onCancel,
		transformFormData,
		submitLabel = 'Submit',
		invalidateQueries = [],
		successMessage = 'Successfully saved',
		successDescription = 'Your changes have been saved.',
		showToasts = true,

		form = $bindable(),
		initialValues,
		editMode = !!initialValues,
		useTransformedUpdateMask = false,
		showWarning,
		footerActions
	}: Props = $props();

	const queryClient = useQueryClient();
	const mutator = createMutation(method);

	// Extract required fields from Zod schema recursively
	function getRequiredFieldsFromZod(
		schema: ZodValidationSchema,
		prefix = ''
	): SvelteSet<string> {
		const required = new SvelteSet<string>();

		if (!(schema instanceof z.ZodObject)) return required;

		for (const [key, value] of Object.entries(schema.shape)) {
			const fieldPath = prefix ? `${prefix}.${key}` : key;
			const fieldSchema = value as z.ZodType;

			// Check if field is optional or defaulted
			const isOptional =
				fieldSchema instanceof z.ZodOptional ||
				fieldSchema instanceof z.ZodDefault;

			// If not optional/defaults and field is not object, then its required
			if (!isOptional && !(fieldSchema instanceof z.ZodObject)) {
				required.add(fieldPath);
			}

			// Handle nested objects
			const innerSchema =
				fieldSchema instanceof z.ZodOptional ||
				fieldSchema instanceof z.ZodDefault
					? (fieldSchema.unwrap() as z.ZodType)
					: fieldSchema;

			if (innerSchema instanceof z.ZodObject) {
				getRequiredFieldsFromZod(innerSchema, fieldPath).forEach((p) =>
					required.add(p)
				);
			}
		}

		return required;
	}

	// Create enhanced field options with required fields from Zod
	const enhancedFieldOptions = $derived.by(() => {
		if (!formFieldSchema) return fieldOptions;

		const requiredFields = getRequiredFieldsFromZod(zodSchema);
		const requiredConfigs = Object.fromEntries(
			Array.from(requiredFields).map((field) => [
				field,
				{ required: true, ...fieldOptions.fieldConfigs?.[field] }
			])
		);

		return {
			...fieldOptions,
			schema: formFieldSchema,
			fieldConfigs: { ...fieldOptions.fieldConfigs, ...requiredConfigs },
			editMode
		};
	});

	// Generate fields from the protobuf schema plus fieldOptions overrides
	const fields = $derived(
		formFieldSchema
			? [
					...generateFormFields(formFieldSchema, enhancedFieldOptions),
					...(enhancedFieldOptions.extraFields ?? [])
				]
			: [...(enhancedFieldOptions.extraFields ?? [])]
	);

	// Split fields to group mappings
	const organizedFields = $derived.by(() => {
		const groups = enhancedFieldOptions.fieldGroups;
		if (!groups || groups.length === 0) {
			// No groups defined, render normally
			return { ungrouped: fields, groups: [] };
		}

		// Mapping fields within groups
		const fieldInGroup = new SvelteSet<string>();
		const groupsWithFields = groups
			.map((group) => {
				const fieldOrderMap = new Map(
					group.fields.map((name, idx) => [name, idx])
				);
				const groupFields = _.sortBy(
					fields.filter((field) => {
						const isInGroup = fieldOrderMap.has(field.name);
						if (isInGroup) fieldInGroup.add(field.name);
						return isInGroup;
					}),
					(field) => fieldOrderMap.get(field.name) // Sort fields in order defined in group
				);
				return { group, fields: groupFields };
			})
			.filter((g) => g.fields.length > 0); // Only include groups with fields

		// Ungrouped
		const ungroupedFields = fields.filter(
			(field) => !fieldInGroup.has(field.name)
		);

		return { ungrouped: ungroupedFields, groups: groupsWithFields };
	});

	// Filter out hidden fields based on conditions
	function filterHiddenFields(
		data: Record<string, unknown>,
		conditionsMap?: Record<string, FieldConditionFn>
	): Record<string, unknown> {
		if (!conditionsMap) return data;

		const filtered = { ...data };

		for (const [fieldPath, conditionFn] of Object.entries(conditionsMap)) {
			const fieldValue = getFieldValue(filtered, fieldPath);
			const result = conditionFn(filtered, fieldValue);

			// Remove field if it's hidden
			if (result && result.visible === false) {
				removeFieldValue(filtered, fieldPath);
			}
		}

		return filtered;
	}

	// Helper to remove nested field value
	function removeFieldValue(obj: Record<string, unknown>, path: string): void {
		const segments = path.split('.');
		const lastSegment = segments.pop();

		if (!lastSegment) return;

		let current = obj;
		for (const segment of segments) {
			if (current[segment] === undefined) return;
			current = current[segment] as Record<string, unknown>;
		}

		delete current[lastSegment];
	}

	let isSubmitClicked = $state(false); // Skip submit on enter
	let validationAttempt = $state(0); // Bumped on submit, lets us re-expand collapsed+err nestings
	let isPending = $derived(mutator.isPending);
	let serverError = $state<string | null>(null);
	let fieldErrors = $state<Record<string, string>>({});

	// Proto json drops false bools, zod defaults would resurrect true
	function emitImplicitBooleans(schema: DescMessage, json: unknown): void {
		if (!json || typeof json !== 'object' || Array.isArray(json)) return;
		const obj = json as Record<string, unknown>;
		for (const field of schema.fields) {
			const key = field.jsonName || field.name;
			if (
				field.fieldKind === 'scalar' &&
				field.scalar === 8 &&
				field.presence === FeatureSet_FieldPresence.IMPLICIT
			) {
				if (obj[key] === undefined) obj[key] = false;
			} else if (field.fieldKind === 'message' && field.message) {
				emitImplicitBooleans(field.message, obj[key]);
			} else if (
				field.fieldKind === 'list' &&
				field.listKind === 'message' &&
				field.message &&
				Array.isArray(obj[key])
			) {
				for (const item of obj[key] as unknown[]) {
					emitImplicitBooleans(field.message, item);
				}
			}
		}
	}

	function transformInitialValues(): Record<string, unknown> | undefined {
		if (!initialValues) return undefined;
		const schema = formFieldSchema ?? requestSchema;
		const message = create(
			schema,
			initialValues as MessageInitShape<typeof schema>
		);
		const json = toJson(schema, message, { registry });
		emitImplicitBooleans(schema, json);
		const result = coerceToZodSchema(json, zodSchema as z.ZodType) as
			Record<string, unknown> | undefined;

		if (fieldOptions.anyFields && result && typeof result === 'object') {
			for (const [fieldPath, resolver] of Object.entries(
				fieldOptions.anyFields
			)) {
				const resolved = resolver(result);
				const innerZod = _.get(resolved, 'zodSchema') as z.ZodType | undefined;
				if (!innerZod) continue;
				const fieldData = _.get(result, fieldPath);
				if (fieldData && typeof fieldData === 'object') {
					_.set(result, fieldPath, coerceToZodSchema(fieldData, innerZod));
				}
			}
		}

		return result;
	}

	function unwrapZodSchema(schema: z.ZodType): z.ZodType {
		if (
			schema instanceof z.ZodOptional ||
			schema instanceof z.ZodNullable ||
			schema instanceof z.ZodDefault
		) {
			return unwrapZodSchema(schema.unwrap() as z.ZodType);
		}
		return schema;
	}

	function coerceToZodSchema(data: unknown, schema: z.ZodType): unknown {
		if (data === undefined || data === null) return data;

		const unwrapped = unwrapZodSchema(schema); // Unwrap options to zod type
		const baseType = unwrapped._zod.def.type; // Get string repr of zod type

		if (baseType === 'bigint' && typeof data === 'string') {
			return BigInt(data);
		}

		if (baseType === 'number' && typeof data === 'string') {
			return Number(data);
		}

		if (unwrapped instanceof z.ZodObject) {
			if (typeof data !== 'object' || Array.isArray(data)) return data;
			const source = data as Record<string, unknown>;
			const result: Record<string, unknown> = { ...source };
			for (const [key, fieldSchema] of Object.entries(unwrapped.shape)) {
				if (key in source) {
					result[key] = coerceToZodSchema(
						source[key],
						fieldSchema as z.ZodType
					);
				}
			}
			return result;
		}

		if (unwrapped instanceof z.ZodArray && Array.isArray(data)) {
			return data.map((item) =>
				coerceToZodSchema(item, unwrapped.element as z.ZodType)
			);
		}

		return data;
	}

	const schemaDefaults = defaults(zod4(zodSchema));
	const initFormData = transformInitialValues();
	const initialData = initFormData
		? {
				...schemaDefaults,
				data: _.merge({}, schemaDefaults.data, initFormData)
			}
		: schemaDefaults;

	let confirmed = $state(!showWarning);
	let showDialog = $state(false);
	let warningContent = $state('');
	let formEl: HTMLFormElement;

	console.log(initialData);
	// New form w/ zod validation
	form = superForm(initialData, {
		validators: zodClient(zodSchema),
		SPA: true,
		dataType: 'json',
		validationMethod: fieldOptions.validationMethod ?? 'auto',
		resetForm: false,
		onSubmit: async ({ formData, cancel }) => {
			// Show warning if defined and returns message to display
			if (!!showWarning && !confirmed) {
				warningContent = showWarning(Object.fromEntries(formData));
				if (warningContent) {
					cancel();
					showDialog = true;
				}
			}
		},
		onUpdate: async ({ form: f, cancel }) => {
			if (!isSubmitClicked) {
				return cancel();
			}
			isSubmitClicked = false;
			validationAttempt++;

			// Create a dynamic schema
			const dynamicSchema =
				fieldOptions.conditionsMap || fieldOptions.anyFields
					? createConditionalSchema(
							zodSchema,
							fieldOptions.conditionsMap,
							fieldOptions.anyFields
						)
					: zodSchema;

			// Validate with dynamic schema. NOTE: This typecast is required and silly
			const result = await (
				dynamicSchema as unknown as z.ZodSchema
			).safeParseAsync(f.data);

			if (!result.success) {
				// Map Zod errors to form errors
				applyValidationIssues(f.errors, result.error.issues);
				f.valid = false;
				scrollToFirstError();
				return;
			}

			// Only submit if the form is valid
			if (f.valid) {
				handleSubmit();
			} else {
				// For root lvl form errors, put in error box at top of form.
				// Pathing to each level of nesting is too abstract and not realistic.
				// Form fields get their own errors.
				if (f.errors._errors && f.errors._errors.length > 0) {
					serverError = f.errors._errors.join('. ');
				}

				scrollToFirstError();
			}
		}
	});

	const { form: formData, enhance, allErrors } = form;

	// Advanced options: fields/groups marked `advanced` hide until toggled on.
	// Auto-enabled when an advanced field already holds a value (editing an
	// entity that uses them) or was misconfigured as required, and again below
	// when a validation error lands on an advanced path.
	const advancedPaths = $derived.by(() => {
		const paths = new SvelteSet<string>();
		for (const field of fields) {
			if (field.advanced) paths.add(field.name);
		}
		for (const group of enhancedFieldOptions.fieldGroups ?? []) {
			if (group.advanced) {
				for (const name of group.fields) paths.add(name);
			}
		}
		// Nested markings (e.g. plugin-contributed providerConfig.foo) also
		// count, so the toggle appears whenever anything can be hidden
		for (const [path, config] of Object.entries(
			enhancedFieldOptions.fieldConfigs ?? {}
		)) {
			if (config.advanced) paths.add(path);
		}
		return paths;
	});

	// Seed once w/ no effects, reseeding fights conds that clear them
	formData.update((data) => {
		fields.forEach((field) => {
			if (
				field.type === 'custom' &&
				field.fieldDescriptor?.fieldKind === 'message' &&
				field.fieldDescriptor?.message?.typeName !== 'google.protobuf.Any' &&
				!field.fieldDescriptor?.message?.typeName?.endsWith('.Any') &&
				!data[field.name]
			) {
				data[field.name] = {};
			} else if (field.type === 'duration' && !data[field.name]) {
				data[field.name] = '0s';
			}

			// Advanced-gated fields never mount in simple mode, so their
			// FormField can't commit fieldConfigs.defaultValue — seed it here or
			// hidden fields emit proto zero values (e.g. allowedRequests: 0).
			if (
				advancedPaths.has(field.name) &&
				data[field.name] === undefined &&
				field.type !== 'timestamp' &&
				hasSignificantValue(field.defaultValue)
			) {
				data[field.name] = _.cloneDeep(field.defaultValue);
			}
		});
		return data;
	});

	// Diffing against this finds actual user edits on submit
	const initialFormSnapshot = initialValues
		? _.cloneDeep($formData)
		: undefined;

	// This is the hub of condition eval - dont make more of these
	provideConditionEvaluator({
		form,
		conditionsMap: fieldOptions.conditionsMap,
		queryClient,
		getFieldOptions: () => enhancedFieldOptions,
		editMode
	});

	const hasAdvanced = $derived(advancedPaths.size > 0);
	let showAdvanced = $state(
		[...advancedPaths].some(
			(path) =>
				hasSignificantValue(getFieldValue(initFormData ?? {}, path)) ||
				fields.some((f) => f.name === path && f.required)
		)
	);
	provideAdvancedVisibility(() => showAdvanced);

	$effect(() => {
		if (showAdvanced || !hasAdvanced) return;
		const errorPaths = [
			...$allErrors.map((error) => error.path),
			...Object.keys(fieldErrors)
		];
		if (
			errorPaths.some((path) =>
				[...advancedPaths].some(
					(advanced) => path === advanced || path.startsWith(`${advanced}.`)
				)
			)
		) {
			showAdvanced = true;
		}
	});

	function scrollToFirstError() {
		// 100ms delay
		setTimeout(() => {
			const errorElement = document.querySelector(
				'[data-fs-field-errors],[data-form-err]'
			);
			if (errorElement) {
				errorElement.scrollIntoView({ behavior: 'smooth', block: 'center' });
			}
		}, 100);
	}

	// Pre-process form values
	async function transformFormValues(
		values: Record<string, unknown>,
		schema?: DescMessage
	): Promise<Record<string, unknown>> {
		if (!schema) return values;

		const preprocessed = await preprocessSpecialFields(values, schema);
		try {
			return messageToPlainData(
				fromJson(schema, preprocessed as JsonValue, {
					ignoreUnknownFields: true,
					registry
				})
			) as Record<string, unknown>;
		} catch (e) {
			console.warn(
				'Failed to use fromJson, falling back to preprocessed values:',
				e
			);
			return preprocessed;
		}
	}

	async function preprocessSpecialFields(
		values: Record<string, unknown>,
		schema: DescMessage
	): Promise<Record<string, unknown>> {
		const result: Record<string, unknown> = {};

		// Build field lookup map and oneof groups in one pass
		const fieldMap = new SvelteMap<string, DescField>();
		const oneofGroups = new SvelteMap<string, string[]>();

		for (const field of schema.fields) {
			const fieldName = field.jsonName || field.name;
			fieldMap.set(fieldName, field);

			if (field.oneof) {
				if (!oneofGroups.has(field.oneof.name))
					oneofGroups.set(field.oneof.name, []);
				oneofGroups.get(field.oneof.name)!.push(fieldName);
			}
		}

		// Track which oneofs have been handled
		const handledOneofs = new SvelteSet<string>();

		for (const [key, value] of Object.entries(values)) {
			// Skip empty values
			if (value === undefined || value === null) continue;

			const field = fieldMap.get(key);

			if (!field) {
				// Unknown field, pass through
				result[key] = value;
				continue;
			}

			// Only the edited resource's ID is sent as a read-only selector.
			if (
				hasOption(field, property) &&
				getOption(field, property)?.readOnly === true &&
				!(editMode && schema === formFieldSchema && field.name === 'id')
			) {
				continue;
			}

			// Handle oneof fields
			if (field.oneof && !handledOneofs.has(field.oneof.name)) {
				handledOneofs.add(field.oneof.name);

				// Find which field in the oneof has a value
				for (const fieldName of oneofGroups.get(field.oneof.name) || []) {
					const fieldValue = values[fieldName];
					if (
						fieldValue !== undefined &&
						fieldValue !== null &&
						fieldValue !== ''
					) {
						result[fieldName] = await processField(
							fieldValue,
							fieldMap.get(fieldName)
						);
						break;
					}
				}
			} else if (!field.oneof) {
				// Resolve inner schema
				const anyResolver = fieldOptions.anyFields?.[key];
				if (
					anyResolver &&
					typeof value === 'object' &&
					value !== null &&
					!Array.isArray(value)
				) {
					const resolved = anyResolver($formData);
					const innerSchema =
						(resolved as AnySchemas)?.formSchema ?? (resolved as DescMessage);
					if (innerSchema) {
						result[key] = await preprocessSpecialFields(
							value as Record<string, unknown>,
							innerSchema
						);
						continue;
					}
				}
				const processed = await processField(value, field);
				// Dropped fields (e.g. untyped Any values) are omitted entirely:
				// fromJson rejects explicit undefined for well-known types.
				if (processed !== undefined) result[key] = processed;
			}
		}

		return result;
	}

	// Transform a single field value based on its type
	async function processField(
		value: unknown,
		field?: DescField
	): Promise<unknown> {
		if (!field || value === undefined || value === null) return value;

		// Preserve protobuf Any values by converting them to Any JSON for fromJson.
		if (
			field.fieldKind === 'message' &&
			field.message?.typeName === 'google.protobuf.Any' &&
			typeof value === 'object' &&
			value !== null &&
			!Array.isArray(value)
		) {
			// A serialized Any (edit mode initialValues): convert to Any JSON.
			if (
				typeof (value as { typeUrl?: unknown }).typeUrl === 'string' &&
				(value as { value?: unknown }).value instanceof Uint8Array
			) {
				if (!(value as { typeUrl: string }).typeUrl) return undefined;
				return toJson(AnySchema, value as Any, {
					registry
				});
			}
			// AnyField stores {'@type': url, ...}; pass through for fromJson.
			// Drop untyped values ({} schema defaults, unresolved resolvers) so
			// they are omitted instead of becoming an Any with an empty type URL.
			const typeUrl = (value as Record<string, unknown>)['@type'];
			return typeof typeUrl === 'string' && typeUrl ? value : undefined;
		}

		// Bytes fields (scalar type 12)
		if (field.fieldKind === 'scalar' && field.scalar === 12) {
			if (value instanceof File) {
				const arrayBuffer = await value.arrayBuffer();
				return protobufBytesJSON(new Uint8Array(arrayBuffer));
			}
			if (value instanceof Uint8Array) return protobufBytesJSON(value);
			// String values need to be base64-encoded for fromJson to handle them
			if (typeof value === 'string' && value.length > 0) {
				const bytes = new TextEncoder().encode(value);
				return btoa(String.fromCharCode(...bytes));
			}
		}

		if (
			field.fieldKind === 'list' &&
			field.listKind === 'scalar' &&
			field.scalar === 12
		) {
			if (Array.isArray(value)) {
				return await Promise.all(
					value.map(async (item) => {
						if (item instanceof File) {
							const arrayBuffer = await item.arrayBuffer();
							return protobufBytesJSON(new Uint8Array(arrayBuffer));
						}
						return protobufBytesJSON(item);
					})
				);
			}
		}

		if (
			(field.fieldKind === 'scalar' &&
				(field.scalar === 3 || field.scalar === 4)) ||
			(field.fieldKind === 'list' &&
				field.listKind === 'scalar' &&
				(field.scalar === 3 || field.scalar === 4))
		) {
			return value;
		}

		// For nested msgs, recurse + preprocess
		if (
			field.fieldKind === 'message' &&
			field.message &&
			typeof value === 'object' &&
			!Array.isArray(value)
		) {
			return await preprocessSpecialFields(
				value as Record<string, unknown>,
				field.message
			);
		}

		// For arrays of msgs, recurse + preprocess each
		if (
			field.fieldKind === 'list' &&
			field.listKind === 'message' &&
			field.message &&
			Array.isArray(value)
		) {
			return await Promise.all(
				value.map((item) => preprocessSpecialFields(item, field.message))
			);
		}

		// Everything else gets fromJson'd
		return value;
	}

	// Handle form submission
	async function handleSubmit(e?: Event) {
		e?.preventDefault();

		const formValues = { ...$formData };
		// Filter out hidden fields before transformation
		const filteredValues = filterHiddenFields(
			formValues,
			fieldOptions.conditionsMap
		);

		// Fields the user actually changed since the form loaded
		const changedFormKeys: string[] = [];
		if (initialFormSnapshot) {
			for (const [key, value] of Object.entries(filteredValues)) {
				if (!_.isEqual(value, initialFormSnapshot[key])) {
					changedFormKeys.push(key);
				}
			}
		}

		const maskField = Array.from(requestSchema.fields).find(
			(f) => f.message?.typeName === 'google.protobuf.FieldMask'
		);

		// Backend rejects masked updates with no dirty paths. Only applies in
		// edit mode: create forms may seed initialValues (which would make the
		// snapshot exist) and may carry FieldMask fields that are populated by
		// transformFormData instead of dirty tracking.
		if (
			initialFormSnapshot &&
			editMode &&
			maskField &&
			!useTransformedUpdateMask &&
			changedFormKeys.length === 0
		) {
			serverError = 'No changes to save. Modify at least one field first.';
			scrollToFirstError();
			return;
		}

		const transformedValues = await transformFormValues(
			filteredValues,
			formFieldSchema
		);

		let messageData: MessageInitShape<I>;
		try {
			if (transformFormData) {
				messageData = await transformFormData(
					transformedValues,
					changedFormKeys
				);
			} else if (formFieldSchema && formFieldSchema !== requestSchema) {
				// Check if request schema expects form data in a nested field
				const messageField = Array.from(requestSchema.fields).find(
					(f) => f.fieldKind === 'message' && f.message === formFieldSchema
				);
				// Use jsonName
				const fieldName = messageField
					? messageField.jsonName || messageField.name
					: '';
				messageData = messageField
					? ({ [fieldName]: transformedValues } as MessageInitShape<I>)
					: (transformedValues as MessageInitShape<I>);
			} else {
				messageData = transformedValues as MessageInitShape<I>;
			}

			// Marking edited fields as dirty in our update mask. Edit mode only:
			// create-mode seeds would otherwise stuff form-only keys (extraFields)
			// into the mask.
			if (initialFormSnapshot && editMode && formFieldSchema && maskField) {
				const nameMap = new SvelteMap<string, string>();
				for (const field of formFieldSchema.fields) {
					nameMap.set(field.jsonName || field.name, field.name);
				}

				const changedPaths = changedFormKeys.map(
					(key) => nameMap.get(key) ?? key
				);
				const maskJsonName = maskField.jsonName || maskField.name;
				const request = messageData as Record<string, unknown>;
				request[maskJsonName] = formUpdateMask(
					changedPaths,
					request[maskJsonName],
					useTransformedUpdateMask,
					[...nameMap.values()]
				);
			}
		} catch (error) {
			serverError =
				error instanceof Error ? error.message : 'Invalid form request';
			scrollToFirstError();
			return;
		}

		// Submit the mutation
		try {
			const message = create(requestSchema, messageData);
			mutator.mutate(message, {
				onSuccess: (data) => {
					// Clear any previous server errors
					serverError = null;
					fieldErrors = {};
					const workItemId = _.get(data, 'workItemId') as string | undefined;
					if (showToasts) {
						const warning = _.get(data, 'warning') as string | undefined;
						if (workItemId) {
							toast.info('Request sent for approval', {
								description: `Work item ${workItemId} must be approved before the change takes effect. Track it under Tasks.`,
								duration: 8000
							});
						} else if (!_.isEmpty(warning)) {
							toast.warning(successMessage, {
								description: warning,
								duration: 8000
							});
						} else {
							toast.success(successMessage, {
								description: successDescription
							});
						}
					}

					// Invalidate queries
					if (workItemId) {
						queryClient.invalidateQueries({
							predicate: (query) =>
								query.queryKey[0] === 'connect-query' &&
								(query.queryKey[1] as { methodName?: string } | undefined)
									?.methodName === 'GetWorkItemList'
						});
					}
					invalidateQueries.forEach((queryName) => {
						queryClient.invalidateQueries({
							predicate: (query) =>
								query.queryKey[0] === 'connect-query' &&
								(query.queryKey[1] as { methodName?: string } | undefined)
									?.methodName === queryName
						});
					});
					onSuccess?.(data);
				},
				onError: (error) => {
					console.error('Mutation error:', error);
					confirmed = false;

					// Extract connect-error
					const parsed = parseConnectError(error);
					const errorMessage = getPubErrorMessage(parsed);
					serverError = errorMessage;

					// Set field-specific errors
					//fieldErrors = {};
					if (parsed.fieldErrors.length > 0) {
						parsed.fieldErrors.forEach((fieldError) => {
							fieldErrors[fieldError.field] = fieldError.message;
						});
					}

					// Show error toast
					if (showToasts) {
						toast.error('Failed to save', {
							description: errorMessage,
							duration: 5000
						});
					}

					scrollToFirstError();
					onError?.(error);
				}
			});
		} catch (error) {
			console.error('Error creating message:', error);
		}
	}
</script>

<div class="@container">
	<Card.Root
		class={cn(
			'mx-auto my-8 max-w-4xl overflow-hidden py-0 shadow-lg transition-shadow duration-300 hover:shadow-xl',
			className
		)}
	>
		{#if title || description}
			<div
				class="relative border-b bg-linear-to-br from-primary/5 via-background to-muted/10 px-4 py-4 @2xl:px-8 @2xl:py-6"
			>
				<div class="space-y-2">
					{#if title}
						<h2
							class="text-xl font-bold tracking-tight text-foreground @2xl:text-2xl"
						>
							{title}
						</h2>
					{/if}
					{#if description}
						<p class="max-w-2xl text-sm leading-relaxed text-muted-foreground">
							{description}
						</p>
					{/if}
				</div>
				<div class="absolute top-1/2 right-8 -translate-y-1/2 opacity-10">
					<div class="h-20 w-20 rounded-full bg-primary/20 blur-2xl"></div>
				</div>
			</div>
		{/if}

		<form
			method="POST"
			enctype="multipart/form-data"
			use:enhance
			bind:this={formEl}
		>
			<Card.Content class="p-0">
				<div
					class="px-4 pb-6 @2xl:px-8 @2xl:pb-8 {fieldOptions.compactMode
						? 'space-y-4'
						: 'space-y-6'}"
				>
					{#if hasAdvanced}
						<div class="flex items-center justify-end gap-2 pt-4">
							<Label
								for={`${formFieldSchema?.typeName ?? 'form'}-advanced-toggle`}
								class="text-xs font-normal text-muted-foreground"
								>Advanced options</Label
							>
							<Switch
								id={`${formFieldSchema?.typeName ?? 'form'}-advanced-toggle`}
								bind:checked={showAdvanced}
							/>
						</div>
					{/if}
					{#if serverError}
						<Alert.Root
							variant="destructive"
							class="my-6 block! border-destructive/30 bg-destructive/5 shadow-sm"
							data-form-err
						>
							<div class="flex gap-3">
								<CircleAlert class="h-5 w-5 text-destructive" />
								<div class="space-y-1">
									<Alert.Title class="text-base font-semibold"
										>Error</Alert.Title
									>
									<Alert.Description class="text-sm"
										>{serverError}</Alert.Description
									>
								</div>
							</div>
						</Alert.Root>
					{:else if $allErrors.length > 0}
						<Alert.Root
							variant="destructive"
							class="my-6 block! border-destructive/30 bg-destructive/5 shadow-sm"
							data-form-err
						>
							<div class="flex gap-3">
								<CircleAlert class="h-5 w-5 text-destructive" />
								<div class="space-y-1">
									<Alert.Title class="text-base font-semibold"
										>Errors</Alert.Title
									>
									<Alert.Description class="text-sm">
										{#each $allErrors as error (error.path)}
											<li>
												{error.messages.join('. ')} (<span>{error.path}</span>)
											</li>
										{/each}
									</Alert.Description>
								</div>
							</div>
						</Alert.Root>
					{/if}

					<!-- Render grouped fields -->
					{#each organizedFields.groups as { group, fields: groupFields } (group.id)}
						<FormFieldGroup
							{form}
							{group}
							fields={groupFields}
							fieldOptions={enhancedFieldOptions}
							{fieldErrors}
							{validationAttempt}
						/>
					{/each}

					<!-- Render ungrouped fields -->
					<!-- eslint-disable-next-line svelte/require-each-key -->
					{#each organizedFields.ungrouped.filter((f) => !f.advanced || f.required || showAdvanced) as field}
						<FormField
							{form}
							{field}
							fieldOptions={enhancedFieldOptions}
							{fieldErrors}
							nestingLevel={1}
						/>
					{/each}
				</div>
			</Card.Content>
			<Separator class="m-0 opacity-50" />
			<Card.Footer
				class="flex justify-end bg-linear-to-t from-muted/20 to-transparent px-4 py-4 @2xl:px-8 @2xl:py-5"
			>
				<div class="flex flex-wrap justify-end gap-3">
					{#if onCancel}
						<Form.Button
							type="button"
							variant="outline"
							onclick={onCancel}
							class="min-w-30 transition-all duration-200 hover:scale-105"
						>
							Cancel
						</Form.Button>
					{/if}
					{#if footerActions}
						{@render footerActions({
							formData: $formData,
							getTransformedFormData: async () => {
								const filtered = filterHiddenFields(
									{ ...$formData },
									fieldOptions.conditionsMap
								);
								return await transformFormValues(filtered, formFieldSchema);
							}
						})}
					{/if}
					<Form.Button
						disabled={isPending}
						class="min-w-30 transition-all duration-200 hover:scale-105 disabled:scale-100"
						onmousedown={() => {
							isSubmitClicked = true;
						}}
						ontouchstart={() => {
							isSubmitClicked = true;
						}}
						onkeydown={(e) => {
							if (e.key === 'Enter' || e.key === ' ') {
								isSubmitClicked = true;
							}
						}}
					>
						{#if isPending}
							<span class="flex items-center gap-2">
								<span
									class="h-4 w-4 animate-spin rounded-full border-2 border-current border-t-transparent"
								></span>
								Submitting...
							</span>
						{:else}
							{submitLabel}
						{/if}
					</Form.Button>
				</div>
			</Card.Footer>
		</form>
	</Card.Root>
</div>
<AlertDialog open={showDialog}>
	<AlertDialogContent>
		<AlertDialogHeader>
			<AlertDialogTitle>Confirm Submission</AlertDialogTitle>
			<AlertDialogDescription>{warningContent}</AlertDialogDescription>
		</AlertDialogHeader>
		<AlertDialogFooter>
			<AlertDialogCancel onclick={() => (showDialog = false)}
				>Cancel</AlertDialogCancel
			>
			<AlertDialogAction
				onclick={() => {
					showDialog = false;
					confirmed = true;
					formEl.requestSubmit();
				}}>{submitLabel}</AlertDialogAction
			>
		</AlertDialogFooter>
	</AlertDialogContent>
</AlertDialog>
