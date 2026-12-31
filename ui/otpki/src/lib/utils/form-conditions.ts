import {
	create,
	type DescField,
	type DescMessage,
	type Message,
	toJson
} from '@bufbuild/protobuf';
import {
	type Duration,
	durationMs,
	type Timestamp,
	timestampDate
} from '@bufbuild/protobuf/wkt';
import { Link2 } from '@lucide/svelte';
import * as _ from 'lodash-es';
import type { Component } from 'svelte';
import { getContext, onDestroy, setContext, untrack } from 'svelte';
import { SvelteMap } from 'svelte/reactivity';
import { get, type Writable } from 'svelte/store';

import { registry } from '#lib/gen/registry';
import {
	createQueryOptions,
	getTransport,
	inFilter,
	paginationRequest,
	type QueryClient
} from '#lib/pki-query';
import type {
	AnySchemas,
	FieldConditionFn,
	FieldConditionResult,
	FormOptions
} from '#lib/types/components/form.svelte';

import { checkPathInObj } from './protobuf-forms';
import { getFieldValue } from './zod-conditions';

// Tells field to reset to its default value
export const RESET_TO_DEFAULT = Symbol('RESET_TO_DEFAULT');

export function getCachedData(
	queryClient: QueryClient | undefined,
	fieldOptions: FormOptions | undefined,
	fieldName: string
): unknown[] {
	const cache = queryClient?.getQueryCache();
	const fieldConfig = fieldOptions?.queryFields?.[fieldName];
	const fieldMethod = fieldConfig?.method?.name;
	if (!fieldMethod || !cache) {
		return [];
	}

	// Find in cache using method name
	const allCached = cache.findAll({
		queryKey: ['connect-query', { methodName: fieldMethod }]
	});
	return (
		allCached?.flatMap((q) => {
			const records = _.get(q, 'state.data.data', []);
			if (!Array.isArray(records)) return [];
			return records.map((record) => {
				if (
					typeof record !== 'object' ||
					record === null ||
					!fieldConfig?.listItemSchema
				) {
					return record;
				}
				// Serialize via proto JSON so google.protobuf.Any fields expand into
				// their {'@type': ...} object form for _.get path lookups. Fall back
				// to the raw record if a nested Any can't be resolved.
				try {
					return toJson(fieldConfig.listItemSchema, record as Message, {
						registry
					}) as Record<string, unknown>;
				} catch {
					return record;
				}
			});
		}) || []
	);
}

function resolve(
	collection: Record<string, unknown>,
	fieldPath: string
): unknown {
	const itemPath = (collection._fieldPath as string)?.match(/^.+\[\d+\]/)?.[0];
	return checkPathInObj(
		itemPath
			? (_.get(collection, itemPath) as Record<string, unknown>)
			: collection,
		fieldPath
	);
}

// Resolve a field descriptor for a possibly-nested path. Descends through
// message fields, and through google.protobuf.Any fields via the form's
// anyFields resolvers (so 'providerConfig.subjectDnAttributes' resolves to
// the list field inside the currently selected provider config message).
function findFieldDescriptor(
	path: string,
	data: Record<string, unknown>,
	fieldOptions?: FormOptions
): DescField | undefined {
	const segments = path.split('.');
	let schema: DescMessage | undefined = fieldOptions?.schema;
	for (let i = 0; i < segments.length; i++) {
		const field = schema?.fields.find(
			(f) => f.name === segments[i] || f.jsonName === segments[i]
		);
		if (!field) return undefined;
		if (i === segments.length - 1) return field;
		if (field.fieldKind !== 'message' || !field.message) return undefined;
		if (field.message.typeName === 'google.protobuf.Any') {
			const resolver = checkPathInObj(
				fieldOptions?.anyFields,
				segments.slice(0, i + 1).join('.')
			);
			const resolved = resolver?.(data);
			schema = (
				resolved && 'typeName' in resolved
					? resolved
					: (resolved as AnySchemas | undefined)?.formSchema
			) as DescMessage | undefined;
		} else {
			schema = field.message;
		}
	}
	return undefined;
}

function match(
	collection: Record<string, unknown>,
	fieldPath: string,
	targetValue: unknown | ((fieldValue: unknown) => boolean)
): boolean {
	const fieldValue = resolve(collection, fieldPath);
	if (typeof targetValue === 'function') {
		return targetValue(fieldValue);
	}
	if (typeof targetValue === 'boolean' || _.isEmpty(targetValue)) {
		return !!fieldValue == targetValue;
	} else if (typeof targetValue === 'string') {
		const fv = fieldValue as string;
		// If quote wrapped, only do full string equality...
		if (_.startsWith(fv, '"') && _.endsWith(fv, '"')) {
			return _.trim(fv, '"') === targetValue;
		}
		// else do suffix, enum labels get truncated so its easier this way...
		return _.endsWith(fv, targetValue);
	}

	return fieldValue === targetValue;
}

// Tag paths read by conditions so evaluator skips unchanged, else always run
function withDeps(
	deps: string[] | undefined,
	fn: FieldConditionFn
): FieldConditionFn {
	if (deps) fn.deps = deps;
	return fn;
}

const mergedDeps = (fns: FieldConditionFn[]): string[] | undefined =>
	fns.every((fn) => fn.deps)
		? _.uniq(fns.flatMap((fn) => fn.deps!))
		: undefined;

/**
 * Helpers
 */
export const conditions = {
	// Show field only when another field has a specific value
	showWhen(field: string, value: unknown): FieldConditionFn {
		return withDeps([field], (data) => {
			const matches = match(data, field, value);
			if (matches) {
				return { visible: true };
			}

			return { visible: false, value: RESET_TO_DEFAULT };
		});
	},

	// Hide field when another field has a specific value
	hideWhen(field: string, value: unknown): FieldConditionFn {
		return withDeps([field], (data) => {
			const matches = match(data, field, value);
			if (matches) {
				return { visible: false, value: RESET_TO_DEFAULT };
			}

			return {};
		});
	},

	// Show and require field when condition is met
	requireWhen(field: string, value: unknown): FieldConditionFn {
		return withDeps([field], (data) => {
			const matches = match(data, field, value);
			return {
				visible: matches,
				required: matches
			};
		});
	},

	// Disable field when condition is met
	disableWhen(field: string, value: unknown): FieldConditionFn {
		return withDeps([field], (data) => {
			const matches = match(data, field, value);
			if (matches) {
				return { disabled: true, value: RESET_TO_DEFAULT };
			}

			return { disabled: false };
		});
	},

	// For mutually exclusive fields - disables when sibling matches value
	// NOTE: Use this for inf loop prevention from cascading form changes
	exclusiveWith(field: string, value: unknown = true): FieldConditionFn {
		return withDeps([field], (data) => {
			const val = resolve(data, field);
			const matches = match(data, field, value);
			if (matches) {
				// Only reset on existing value
				const thisHasValue = !_.isNil(val) && !_.isEmpty(val);
				return {
					disabled: true,
					value: thisHasValue ? RESET_TO_DEFAULT : undefined
				};
			}

			return { disabled: false };
		});
	},

	// Lock value and disable field when condition is met
	lockWhen(field: string, value: unknown): FieldConditionFn {
		return withDeps([field], (data) => ({
			disabled: match(data, field, value)
		}));
	},

	// Unlock value and enable field when condition is met
	unlockWhen(field: string, value: unknown): FieldConditionFn {
		return withDeps([field], (data) => ({
			disabled: !match(data, field, value)
		}));
	},

	// Enable field when condition is met
	enableWhen(field: string, value: unknown): FieldConditionFn {
		return withDeps([field], (data) => {
			const matches = match(data, field, value);
			if (matches) {
				return { disabled: false };
			}

			return { disabled: true, value: RESET_TO_DEFAULT };
		});
	},

	// Clear fields value when condition is met
	clearWhen(field: string, value: unknown): FieldConditionFn {
		return withDeps([field], (data) => {
			const matches = match(data, field, value);
			if (matches) {
				return { value: RESET_TO_DEFAULT };
			}

			return {};
		});
	},

	// Combine multiple with AND logic
	all(...conditions: FieldConditionFn[]): FieldConditionFn {
		return withDeps(mergedDeps(conditions), (data, fieldValue, queryClient) => {
			const results = conditions.map((fn) => fn(data, fieldValue, queryClient));
			// Merge all results, with later results overriding earlier ones
			return results.reduce(
				(acc, result) => ({
					...acc,
					...result
				}),
				{}
			);
		});
	},

	// Returns first condition triggered
	shortOr(...conditions: FieldConditionFn[]): FieldConditionFn {
		return withDeps(mergedDeps(conditions), (data, fv, qc, f) => {
			for (const fn of conditions) {
				const r = fn(data, fv, qc, f);
				if (
					r &&
					(r.disabled ||
						r.required ||
						r.visible === false ||
						r.value !== undefined ||
						r.options)
				)
					return r;
			}
			return conditions.at(-1)?.(data, fv, qc, f) ?? {};
		});
	},

	// Merges only triggered results else {} if none trigger
	anyOr(...conditions: FieldConditionFn[]): FieldConditionFn {
		const isTriggered = (r: ReturnType<FieldConditionFn>) =>
			r &&
			(r.disabled ||
				r.required ||
				r.visible === false ||
				r.value !== undefined ||
				r.options);
		return withDeps(mergedDeps(conditions), (data, fv, qc, f) => {
			const results = conditions.map((fn) => fn(data, fv, qc, f));
			const active = results.filter(isTriggered);
			return active.length
				? active.reduce((acc, r) => ({ ...acc, ...r }), {})
				: {};
		});
	},

	// Combine multiple with OR logic for visibility
	anyVisible(...conditions: FieldConditionFn[]): FieldConditionFn {
		return withDeps(mergedDeps(conditions), (data, fieldValue, queryClient) => {
			const results = conditions.map((fn) => fn(data, fieldValue, queryClient));
			const visible = results.some((r) => r?.visible === true);
			return { visible };
		});
	},

	// Apply a condition only while another field matches
	when(field: string, value: unknown, fn: FieldConditionFn): FieldConditionFn {
		return withDeps(
			fn.deps ? _.uniq([field, ...fn.deps]) : undefined,
			(data, fieldValue, queryClient, fieldOptions) =>
				match(data, field, value)
					? fn(data, fieldValue, queryClient, fieldOptions)
					: {}
		);
	},

	// Change props in multiple cases, based on a value
	switchOn(
		field: string,
		cases: Record<string, ReturnType<FieldConditionFn>>
	): FieldConditionFn {
		return withDeps(
			[field],
			(data) =>
				_.find(_.entries(cases), ([key]) => match(data, field, key))?.[1] || {}
		);
	},

	// Show field based on multiple field values
	showWhenAll(conditions: Record<string, unknown>): FieldConditionFn {
		return withDeps(Object.keys(conditions), (data) => {
			const allMatch = Object.entries(conditions).every(
				([field, value]) => resolve(data, field) === value
			);
			return { visible: allMatch };
		});
	},

	// Show field when any of the conditions match
	showWhenAny(conditions: Record<string, unknown>): FieldConditionFn {
		return withDeps(Object.keys(conditions), (data) => {
			const anyMatch = Object.entries(conditions).some(
				([field, value]) => resolve(data, field) === value
			);

			if (anyMatch) {
				return { visible: true };
			}

			return { visible: false, value: RESET_TO_DEFAULT };
		});
	},

	// Validation based on condition
	validateWhen(
		field: string,
		value: unknown,
		validator: (fieldValue: unknown) => string | undefined
	): FieldConditionFn {
		return withDeps([field], (data) => {
			if (match(data, field, value)) {
				return { validate: validator };
			}
			return {};
		});
	},

	// Set field value based on another field's value
	setValue(value: unknown): FieldConditionFn {
		return withDeps([], () => ({ value }));
	},

	// Set field value conditionally
	setValueWhen(
		field: string,
		condition: unknown,
		value: unknown
	): FieldConditionFn {
		return withDeps([field], (data) => {
			if (match(data, field, condition)) {
				return { value };
			}
			return {};
		});
	},

	// Set default value for field
	setDefault(defaultValue: unknown): FieldConditionFn {
		return withDeps([], () => ({ defaultValue }));
	},

	// Set default value conditionally
	setDefaultWhen(
		field: string,
		condition: unknown,
		defaultValue: unknown
	): FieldConditionFn {
		return withDeps([field], (data) => {
			if (match(data, field, condition)) {
				return { defaultValue };
			}
			return {};
		});
	},

	// Compute field value based on other fields (reads arbitrary paths, so
	// it stays untagged and re-runs every pass)
	compute(fn: (data: Record<string, unknown>) => unknown): FieldConditionFn {
		return (data) => ({ value: fn(data) });
	},

	// Copy value from another field
	copyFrom(sourceField: string): FieldConditionFn {
		return withDeps([sourceField], (data) => ({
			value: resolve(data, sourceField)
		}));
	},

	// Set multiple properties at once
	set(properties: ReturnType<FieldConditionFn>): FieldConditionFn {
		return withDeps([], () => properties);
	},

	// For linking query fields together, ie: scoping options of one based on selection of another
	includeFrom(sourceField: string, filterKey: string = 'id'): FieldConditionFn {
		return withDeps([sourceField], (data, fieldValue) => {
			const sourceValues = resolve(data, sourceField);
			if (
				!sourceValues ||
				(_.isArray(sourceValues) && sourceValues.length === 0)
			) {
				// If no source values, disable and clear
				return {
					disabled: true,
					value: RESET_TO_DEFAULT,
					props: {
						filter: null
					}
				};
			}
			const filterValues = _.isArray(sourceValues)
				? sourceValues
				: [sourceValues];
			const valueExists = fieldValue && filterValues.includes(fieldValue);
			return {
				disabled: false,
				props: {
					filter: {
						key: filterKey,
						values: filterValues
					}
				},
				// Clear value if it doesn't exist
				value: valueExists ? undefined : RESET_TO_DEFAULT
			};
		});
	},

	// Similar to includeFrom, but annotates filter-matches instead of excluding non-matches
	markFrom(
		sourceField: string,
		filterKey: string = 'id',
		component?: Component
	): FieldConditionFn {
		return withDeps([sourceField], (data) => {
			const sourceValues = resolve(data, sourceField);
			const filterValues = _.isArray(sourceValues)
				? sourceValues
				: [sourceValues];
			return {
				disabled: false,
				props: {
					filter: {
						key: filterKey,
						values: filterValues,
						action: 'highlight',
						component
					}
				}
			};
		});
	},

	// Include options from a foreign field of the selected source records
	includeFromForeign(
		sourceField: string | string[],
		foreignField: string,
		{
			filterKey = 'id',
			disableOnNone = true,
			allOnEmpty = true,
			emptyListIsNone = false
		} = {}
	): FieldConditionFn {
		return (data, fieldValue, queryClient, fieldOptions) => {
			const sourceFields = _.castArray(sourceField);
			const allFilterValueSets: unknown[][] = [];

			for (const field of sourceFields) {
				const fieldConfig = fieldOptions?.queryFields?.[field];

				const sourceValue = resolve(data, field);
				if (
					!sourceValue ||
					(_.isArray(sourceValue) && sourceValue.length === 0)
				) {
					continue;
				}

				const sourceValues = _.castArray(sourceValue).filter(Boolean);
				const valueField = fieldConfig?.valueField ?? 'id';
				const cached = getCachedData(queryClient, fieldOptions, field);
				const sourceRecords = sourceValues.flatMap((id) => {
					const record = cached.find(
						(row) => String(_.get(row, valueField)) === String(id)
					);
					return record ? [record] : [];
				});

				if (
					queryClient &&
					fieldConfig &&
					sourceRecords.length < sourceValues.length
				) {
					const filters = [
						...(fieldConfig.filters ?? []),
						inFilter(valueField, sourceValues.map(String))
					];
					const pagination = paginationRequest({
						pageSize: BigInt(sourceValues.length),
						filters
					});
					const input = fieldConfig.buildRequest
						? fieldConfig.buildRequest(pagination, filters, data)
						: create(fieldConfig.requestSchema, { pagination });
					// Conditions run outside Svelte component initialization.
					const options = createQueryOptions(fieldConfig.method, input, {
						transport: getTransport()
					});
					const state = queryClient.getQueryState(options.queryKey);
					if (!state) void queryClient.query(options).catch(_.noop);
					if (!state || state.status === 'pending') {
						return {
							disabled: true,
							props: {
								filter: null,
								loadingQuery: { isLoading: true },
								loadingMessage: 'Loading related options...'
							}
						};
					}
				}

				if (sourceRecords.length > 0) {
					const filterValues = _.uniq(
						_.flatMapDeep(sourceRecords, (r) => _.get(r, foreignField))
					).filter(Boolean);

					if (filterValues.length > 0) {
						allFilterValueSets.push(filterValues);
					} else if (emptyListIsNone) {
						// The record was found but its allowlist is empty — some
						// backends treat that as "none allowed" rather than
						// "unrestricted" (e.g. EE profile publishers).
						allFilterValueSets.push([]);
					}
				}
			}

			// Filtering
			let finalFilterValues: unknown[] = [];
			if (allFilterValueSets.length === 0) {
				if (allOnEmpty) {
					return {
						disabled: false,
						props: { filter: null }
					};
				} else if (disableOnNone) {
					return {
						disabled: true,
						value: RESET_TO_DEFAULT,
						props: { filter: null },
						foreign: true
					};
				} else {
					finalFilterValues = [];
				}
			} else if (allFilterValueSets.length === 1) {
				// Only one source field has values - use its filter values
				finalFilterValues = allFilterValueSets[0];
			} else {
				// Multiple source fields have values - compute intersection
				finalFilterValues = _.intersection(...allFilterValueSets);
			}

			// Check if current value is still valid. An empty result only means
			// "unrestricted" when no constraint set was produced at all — a set
			// pushed as empty (emptyListIsNone) or an empty intersection means
			// nothing is allowed.
			const valueStillValid =
				!fieldValue ||
				(finalFilterValues.length === 0 &&
					allOnEmpty &&
					allFilterValueSets.length === 0) ||
				(_.isArray(fieldValue)
					? _.every(fieldValue, (v) =>
							_.some(finalFilterValues, (f) => f === v)
						)
					: _.some(finalFilterValues, (f) => f === fieldValue));

			return {
				disabled: disableOnNone && _.isEmpty(finalFilterValues),
				props: {
					filter:
						finalFilterValues.length > 0
							? { key: filterKey, values: finalFilterValues }
							: !allOnEmpty
								? null
								: { key: filterKey, values: [] },
					loadingQuery: null,
					loadingMessage: ''
				},
				placeholder: undefined,
				value: valueStillValid ? undefined : RESET_TO_DEFAULT,
				foreign: true
			};
		};
	},

	checkForeignField(
		sourceField: string,
		foreignField: string,
		expectedValue: unknown = true,
		additionalEffects?: Record<string, unknown>
	): FieldConditionFn {
		return (data, fieldValue, queryClient, fieldOptions) => {
			const sourceValue = resolve(data, sourceField);

			// If no source value selected, return empty w/ no changes
			if (
				!sourceValue ||
				(_.isArray(sourceValue) && sourceValue.length === 0)
			) {
				return {};
			}

			const cached = getCachedData(queryClient, fieldOptions, sourceField);

			const sourceRecords =
				cached?.filter((r) => _.get(r, 'id') === sourceValue) || [];

			if (sourceRecords.length === 0) {
				return {}; // No cached record found, return empty
			}
			const foreignValue = _.get(sourceRecords[0], foreignField);
			const matches =
				_.isBoolean(expectedValue) && !_.isBoolean(foreignValue)
					? expectedValue !== _.isEmpty(foreignValue)
					: foreignValue === expectedValue;

			return _.merge(
				{
					visible: matches,
					value: matches ? undefined : RESET_TO_DEFAULT,
					foreign: true
				},
				additionalEffects || {}
			);
		};
	},

	// Apply default value and modifiability from fk
	applyForeignDefaults(
		{
			sourceField,
			defaultValueField,
			modifiableField,
			visibilityField,
			requiredField
		} = {} as Record<string, string>
	): FieldConditionFn {
		return (data, fieldValue, queryClient, fieldOptions) => {
			const sourceValue = resolve(data, sourceField);
			if (
				!sourceValue ||
				(_.isArray(sourceValue) && sourceValue.length === 0)
			) {
				return {};
			}

			const cached = getCachedData(queryClient, fieldOptions, sourceField);

			const sourceRecord = cached?.find((r) => _.get(r, 'id') === sourceValue);

			if (!sourceRecord) {
				return {};
			}

			const result: Record<string, unknown> = { foreign: true };
			let defaultValue: unknown;
			if (defaultValueField) {
				defaultValue = _.get(sourceRecord, defaultValueField);
			}

			if (visibilityField) {
				const vMod = visibilityField[0] === '!';
				const checkVis = _.get(
					sourceRecord,
					vMod ? visibilityField.slice(1) : visibilityField
				);
				result.visible =
					(_.isBoolean(checkVis) ? checkVis : !_.isEmpty(checkVis)) === !vMod;
				result.value = !result.visible ? RESET_TO_DEFAULT : result.value;
			}
			// A hidden field keeps its reset value: foreign defaults must not be
			// injected into a field the caller can't see (e.g. a profile's stored
			// year-1 validity sentinel would otherwise land in the form).
			const hidden = result.visible === false;

			let isModifiable = true;
			if (modifiableField) {
				const mMod = modifiableField[0] === '!';
				const checkMod = _.get(
					sourceRecord,
					mMod ? modifiableField.slice(1) : modifiableField
				);
				isModifiable =
					(_.isBoolean(checkMod) ? checkMod : !_.isEmpty(checkMod)) === !mMod;
			}

			if (_.isArray(defaultValue) && !_.isEmpty(defaultValue)) {
				// Handling arrays
				// Pass the allowed items and modifiability through props
				result.visible = true; // Always show field if we have defaults
				result.props = {
					allowedItems: defaultValue,
					itemsModifiable: isModifiable
				};

				// Convert numeric enum values to string labels using the schema
				let convertedValue = defaultValue;
				const defaultFieldDesc = findFieldDescriptor(
					defaultValueField,
					data,
					fieldOptions
				);

				// List-of-message defaults may come from a foreign message whose
				// shape is wider than the target's (e.g. end-entity profile
				// attribute slots carry required/modifiable/regex flags). Keep
				// only keys the target message defines; map numeric enums to names.
				if (
					defaultFieldDesc?.fieldKind === 'list' &&
					defaultFieldDesc.listKind === 'message' &&
					defaultFieldDesc.message
				) {
					const itemFields = new Map<string, DescField>();
					for (const f of defaultFieldDesc.message.fields) {
						itemFields.set(f.name, f);
						if (f.jsonName) itemFields.set(f.jsonName, f);
					}
					convertedValue = _.map(
						defaultValue,
						(item: Record<string, unknown>) => {
							if (typeof item !== 'object' || item === null) {
								return item;
							}
							const convertedItem: Record<string, unknown> = {};
							for (const [key, v] of Object.entries(item)) {
								const itemField = itemFields.get(key);
								if (!itemField) continue;
								if (itemField.fieldKind === 'enum' && typeof v === 'number') {
									convertedItem[itemField.jsonName ?? key] =
										itemField.enum.values.find((e) => e.number === v)?.name ??
										v;
								} else {
									convertedItem[itemField.jsonName ?? key] = v;
								}
							}
							return convertedItem;
						}
					);
				}

				if (!isModifiable) {
					result.value = convertedValue;
					result.disabled = true;
				} else if (
					!fieldValue ||
					(_.isArray(fieldValue) && fieldValue.length === 0)
				) {
					result.value = convertedValue;
				}
			} else {
				// Non arrays
				if (
					defaultValue !== undefined &&
					typeof defaultValue === 'number' &&
					fieldOptions?.schema
				) {
					// Handle enum
					const fieldDesc = defaultValueField
						? findFieldDescriptor(defaultValueField, data, fieldOptions)
						: undefined;
					if (fieldDesc?.fieldKind === 'enum') {
						const enumValue = fieldDesc.enum.values.find(
							(v) => v.number === defaultValue
						);
						if (enumValue) {
							defaultValue = enumValue.name;
						}
					}
				} else if (
					defaultValue !== undefined &&
					_.isObject(defaultValue) &&
					(defaultValue as { $typeName?: string })?.$typeName
				) {
					// Process proto defined objects
					const typeName = (defaultValue as { $typeName?: string })?.$typeName;
					if (typeName === 'google.protobuf.Timestamp') {
						const ts = defaultValue as Timestamp;
						defaultValue = timestampDate(ts).toISOString();
					} else if (typeName === 'google.protobuf.Duration') {
						const dts = defaultValue as Duration;
						const epochMs = durationMs(dts);
						defaultValue = `${Math.floor(epochMs / 1000)}s`;
					}
				}

				if (modifiableField) {
					if (!isModifiable) {
						result.disabled = true;
						if (defaultValue !== undefined && !hidden) {
							result.value = defaultValue;
						}
					} else if (defaultValue !== undefined && !fieldValue && !hidden) {
						result.value = defaultValue;
					}
				} else if (defaultValue !== undefined && !fieldValue && !hidden) {
					result.value = defaultValue;
				}
			}

			if (requiredField) {
				const rMod = requiredField[0] === '!';
				const isRequired = _.get(
					sourceRecord,
					rMod ? requiredField.slice(1) : requiredField
				);
				result.required =
					(_.isBoolean(isRequired) ? isRequired : !_.isEmpty(isRequired)) ===
					(!rMod && result.visible);
			}
			return result;
		};
	},

	// Mark options from a foreign field instead of filtering them
	markFromForeign(
		sourceField: string,
		foreignField: string,
		{ filterKey = 'id', component = Link2 } = {}
	): FieldConditionFn {
		return (data, fieldValue, queryClient) => {
			const filter = this.includeFromForeign(sourceField, foreignField, {
				filterKey,
				disableOnNone: false
			});
			const result = filter(data, fieldValue, queryClient);
			if (!_.isUndefined(result?.props?.filter)) {
				result.props.filter = _.merge(result.props.filter || {}, {
					action: 'highlight',
					component
				});
			}
			return {
				...result,
				disabled: false,
				value: undefined
			};
		};
	},

	// Link a duration field to a datetime field for offset calculation
	linkDurationToDate(dateField: string): FieldConditionFn {
		return withDeps([dateField], (data) => {
			const dateValue = data[dateField];
			const referenceDate =
				dateValue && typeof dateValue === 'object' && 'seconds' in dateValue
					? timestampDate(dateValue as Timestamp)
					: null;

			return {
				props: {
					referenceDate
				}
			};
		});
	}
};

export interface ConditionEvaluatorOptions {
	// only data store is needed, superforms works
	form: { form: Writable<Record<string, unknown>> };
	conditionsMap?: Record<string, FieldConditionFn>;
	queryClient?: QueryClient;
	getFieldOptions: () => FormOptions;
	editMode?: boolean;
}

interface TrackedPath {
	fn: FieldConditionFn;
	defaultValue?: unknown;
	depValues?: unknown[];
	lastResult?: FieldConditionResult;
}

const CONTEXT_KEY = Symbol('form-condition-evaluator');

// Cascades deeper than this === conditions fighting over fields
const MAX_PASSES = 10;

// Rejects class instances lodash can still copy
function cloneData<T>(data: T): T {
	try {
		return structuredClone(data);
	} catch {
		return _.cloneDeep(data);
	}
}

// Runs conditions once per change, batches into one write
export class ConditionEvaluator {
	#formData: Writable<Record<string, unknown>>;
	#conditionsMap?: Record<string, FieldConditionFn>;
	#queryClient?: QueryClient;
	#getFieldOptions: () => FormOptions;
	#initialData?: Record<string, unknown>;
	#tracked = new Map<string, TrackedPath>();
	#results = new SvelteMap<string, FieldConditionResult>();
	#applying = false;
	#queued = false;
	#evalCount = 0; // condition fns actually run during current stabilize
	#unsubscribe: () => void;
	#cacheUnsubscribe?: () => void;

	constructor(options: ConditionEvaluatorOptions) {
		this.#formData = options.form.form;
		this.#conditionsMap = options.conditionsMap;
		this.#queryClient = options.queryClient;
		this.#getFieldOptions = options.getFieldOptions;
		if (options.editMode) {
			this.#initialData = cloneData(get(this.#formData));
		}
		// concrete keys always apply (like submit-time validation), wildcards register on first lookup
		for (const [key, fn] of Object.entries(options.conditionsMap ?? {})) {
			if (!key.includes('*')) this.#tracked.set(key, { fn });
		}
		this.#unsubscribe = this.#formData.subscribe(() => {
			if (!this.#applying) this.#schedule();
		});

		// Use cache when referencing foreign data models, ie end entity profile
		this.#cacheUnsubscribe = this.#queryClient
			?.getQueryCache()
			.subscribe((event) => {
				if (
					event.type === 'updated' &&
					(event.action.type === 'success' || event.action.type === 'error')
				) {
					this.#schedule();
				}
			});
	}

	destroy() {
		this.#unsubscribe();
		this.#cacheUnsubscribe?.();
	}

	// Per-field result, registers unseen paths, callers only re-render on their own changes
	result(
		path: string,
		defaultValue?: unknown
	): FieldConditionResult | undefined {
		const committed = this.#results.get(path); // reactive read
		let tracked = this.#tracked.get(path);
		if (!tracked) {
			const fn = checkPathInObj(this.#conditionsMap, path);
			if (!fn) return undefined;
			tracked = { fn, defaultValue };
			this.#tracked.set(path, tracked);
			this.#schedule();
		} else if (
			tracked.defaultValue === undefined &&
			defaultValue !== undefined
		) {
			tracked.defaultValue = defaultValue; // refine from the rendered field
		}
		if (committed) return committed;
		// not committed yet on first shot, eval sync
		const entry = tracked;
		return untrack(() => this.#evaluate(path, entry, get(this.#formData)));
	}

	visible(path: string): boolean {
		return this.result(path)?.visible !== false;
	}

	#schedule() {
		if (this.#queued) return;
		this.#queued = true;
		queueMicrotask(() => {
			this.#queued = false;
			this.#stabilize(get(this.#formData));
		});
	}

	// eval + apply forced values until stable then flush
	#stabilize(data: Record<string, unknown>) {
		this.#evalCount = 0;
		const start = performance.now();
		let current = data;
		// eslint-disable-next-line no-useless-assignment
		let passes = 0;
		let writeCount = 0;
		for (let pass = 0; ; pass++) {
			passes = pass + 1;
			this.#prune(current);
			const { results, writes } = this.#evaluateAll(current);
			if (writes.length === 0 || pass >= MAX_PASSES) {
				if (writes.length > 0) {
					console.warn(
						'Form conditions did not converge, still forcing:',
						writes.map((w) => w.path)
					);
				}
				for (const [path, result] of results) {
					if (!_.isEqual(this.#results.get(path), result)) {
						this.#results.set(path, result);
					}
				}
				break;
			}
			writeCount += writes.length;
			if (current === data) current = cloneData(data);
			for (const { path, value } of writes) {
				// A parent write may have removed this array item in the same pass.
				const item = path.match(/^(.*)\[(\d+)\]/);
				if (item) {
					const array = getFieldValue(current, item[1]);
					if (!Array.isArray(array) || Number(item[2]) >= array.length)
						continue;
				}
				_.set(current, path, value);
			}
		}
		if (current !== data) {
			this.#applying = true;
			try {
				this.#formData.set(current);
			} finally {
				this.#applying = false;
			}
		}
		// NOTE: DONT REMOVE, DEBUGS CONDITIONAL CHAIN LENGTH
		console.debug(
			`[form-conditions] ran ${this.#evalCount}/${this.#tracked.size} conditions, ` +
				`${passes} pass(es), ${writeCount} forced write(s), ` +
				`${(performance.now() - start).toFixed(1)}ms`
		);
	}

	#evaluateAll(data: Record<string, unknown>) {
		const results = new Map<string, FieldConditionResult>();
		const writes: { path: string; value: unknown }[] = [];
		for (const [path, tracked] of this.#tracked) {
			const result = this.#evaluate(path, tracked, data);
			results.set(path, result);
			if (result.value === undefined) {
				continue;
			}
			const target =
				result.value === RESET_TO_DEFAULT ? tracked.defaultValue : result.value;
			const currentValue = getFieldValue(data, path);
			if (_.isEqual(currentValue, target)) {
				continue;
			}
			// Foreign defaults never mutate untouched fields in edit forms
			if (this.#initialData && result.foreign === true) {
				const initial = getFieldValue(this.#initialData, path);
				if (_.isEqual(currentValue, initial)) continue;
			}
			writes.push({ path, value: target });
		}
		return { results, writes };
	}

	#evaluate(
		path: string,
		tracked: TrackedPath,
		data: Record<string, unknown>
	): FieldConditionResult {
		const scoped = { ...data, _fieldPath: path };
		const deps = tracked.fn.deps;
		if (deps) {
			const depValues = [
				getFieldValue(data, path),
				...deps.map((dep) => resolve(scoped, dep))
			];
			if (tracked.lastResult && _.isEqual(depValues, tracked.depValues)) {
				return tracked.lastResult;
			}
			tracked.depValues = depValues;
		}
		this.#evalCount++;
		const result =
			tracked.fn(
				scoped,
				getFieldValue(data, path),
				this.#queryClient,
				this.#getFieldOptions()
			) || {};
		tracked.lastResult = result;
		return result;
	}

	// Drop paths in array so conditions cant rewrite
	#prune(data: Record<string, unknown>) {
		for (const path of [...this.#tracked.keys()]) {
			const arrayItem = path.match(/^(.*)\[(\d+)\]/);
			if (!arrayItem) continue;
			const arr = getFieldValue(data, arrayItem[1]);
			if (!Array.isArray(arr) || Number(arrayItem[2]) >= arr.length) {
				this.#tracked.delete(path);
				this.#results.delete(path);
			}
		}
	}
}

export function provideConditionEvaluator(
	options: ConditionEvaluatorOptions
): ConditionEvaluator {
	const evaluator = new ConditionEvaluator(options);
	setContext(CONTEXT_KEY, evaluator);
	onDestroy(() => evaluator.destroy());
	return evaluator;
}

export function useConditionEvaluator(): ConditionEvaluator | undefined {
	return getContext(CONTEXT_KEY);
}
