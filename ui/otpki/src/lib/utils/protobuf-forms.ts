import type { DescEnum, DescField, DescMessage } from '@bufbuild/protobuf';
import { getOption, hasOption } from '@bufbuild/protobuf';
import abbreviates from 'case-police/dict/abbreviates.json';
import general from 'case-police/dict/general.json';
import _ from 'lodash';

import type {
	FormFieldConfig,
	FormOptions
} from '#lib/types/components/form.svelte';
import {
	field as fieldRules,
	Ignore,
	oneof as oneofRules
} from '#proto/buf/validate/validate_pb';
import { property } from '#proto/openapiv3/annotations_pb';

import pki from './pki-dict.json';

// Field type from pb schema
export type DerivedFieldType =
	| 'string'
	| 'int'
	| 'double'
	| 'bool'
	| 'enum'
	| 'timestamp'
	| 'duration'
	| 'bytes'
	| 'unknown';

// Derive field type from pb field descriptor
export function deriveFieldType(field: DescField): DerivedFieldType {
	if (field.fieldKind === 'enum') {
		return 'enum';
	}
	if (field.fieldKind === 'message' && field.message) {
		const typeName = field.message.typeName;
		if (
			typeName === 'google.protobuf.Timestamp' ||
			typeName.endsWith('.Timestamp')
		) {
			return 'timestamp';
		}
		if (
			typeName === 'google.protobuf.Duration' ||
			typeName.endsWith('.Duration')
		) {
			return 'duration';
		}
	}
	if (field.fieldKind === 'scalar' && field.scalar !== undefined) {
		const s = field.scalar;
		// BOOL (type 8)
		if (s === 8) return 'bool';
		// STRING (type 9)
		if (s === 9) return 'string';
		// BYTES (type 12)
		if (s === 12) return 'bytes';
		// DOUBLE/FLOAT (types 1, 2)
		if (s === 1 || s === 2) return 'double';
		// INT types (3-7, 13, 15-18)
		if ((s >= 3 && s <= 7) || s === 13 || (s >= 15 && s <= 18)) return 'int';
	}
	return 'unknown';
}

// Make required if buf.validate rules make this required
export function isProtoFieldRequired(field: DescField): boolean {
	if (!hasOption(field, fieldRules)) return false;
	const rules = getOption(field, fieldRules);
	if (rules.ignore !== Ignore.UNSPECIFIED) return false;
	if (rules.required) return true;
	if (rules.type.case === 'string') return rules.type.value.minLen > 0n;
	if (rules.type.case === 'repeated') return rules.type.value.minItems > 0n;
	return false;
}

// Whether a oneof group carries (buf.validate.oneof).required = true
export function isProtoOneofRequired(oneof: DescField['oneof']): boolean {
	if (!oneof || !hasOption(oneof, oneofRules)) return false;
	return getOption(oneof, oneofRules).required === true;
}

function matchesOne(pattern: string, path: string): boolean {
	// *.fieldName matches any.path.fieldName
	if (pattern.startsWith('*.')) {
		const fieldName = pattern.slice(2);
		return path.endsWith('.' + fieldName) || path === fieldName;
	}

	if (pattern.endsWith('.*')) {
		const fieldName = pattern.slice(0, -2);
		return path.startsWith(fieldName) || path === fieldName;
	}

	return false;
}

// Bidirection pattern:path check
export function matchesPattern(a: string, b: string): boolean {
	if (a === b) return true;
	return matchesOne(a, b) || matchesOne(b, a);
}

export function checkPathInArr(
	configs: string[] | undefined,
	path: string
): boolean {
	if (!configs) return false;
	return configs.some((pattern) => matchesPattern(pattern, path));
}

export function checkPathInObj<T>(
	configs: Record<string, T> | undefined,
	path: string
): T | undefined {
	if (!configs) return undefined;
	return resolvePathInObj(configs, path, '');
}

// Have to recurse w/ limit because schemas are dumb and self-referential.
// Doenst affect sig of checkPath, since path building should be handled internally.
function resolvePathInObj<T>(
	obj: Record<string, T>,
	path: string,
	parentPath: string,
	maxDepth: number = 5
): T | undefined {
	if (!maxDepth) return undefined;
	for (const [key, value] of Object.entries(obj)) {
		const resolvedPath = parentPath ? `${parentPath}.${key}` : key;
		if (matchesPattern(resolvedPath, path)) {
			return value;
		}

		if (_.isObjectLike(value) && _.keys(value).length > 0) {
			const result = resolvePathInObj(
				value as Record<string, T>,
				path,
				resolvedPath,
				maxDepth - 1
			);
			if (result !== undefined) return result;
		}
	}

	return undefined;
}

// Helper to process enum values and create options with common prefix stripped
export function getEnumOptions(enumDesc: DescEnum): Record<string, string> {
	const allValues = enumDesc.values.filter(
		(v) => !v.name.toLowerCase().includes('unspecified')
	);
	let commonPrefix = '';
	const MIN_SUFFIX_LENGTH = 3; // Minimum len of remaining text on trunc

	// Find common prefix from name
	if (allValues.length > 0) {
		const firstParts = allValues[0].name.split('_');
		for (let i = 1; i <= firstParts.length; i++) {
			const testPrefix = firstParts.slice(0, i).join('_') + '_';

			// Check if everything starts with this prefix
			const allHavePrefix = allValues.every((v) =>
				v.name.startsWith(testPrefix)
			);
			const allHaveSufficientSuffix = allValues.every(
				(v) => v.name.slice(testPrefix.length).length >= MIN_SUFFIX_LENGTH
			);

			if (allHavePrefix && allHaveSufficientSuffix) {
				commonPrefix = testPrefix;
			}
		}
	}

	// Strip prefix from each label
	return Object.fromEntries(
		allValues.map((v) => {
			const displayName = commonPrefix
				? v.name.slice(commonPrefix.length)
				: v.name;
			return [displayName, v.name];
		})
	);
}

// Generate form field configurations from a protobuf message schema
export function generateFormFields(
	schema: DescMessage,
	options: FormOptions = {},
	parentPath: string = ''
): FormFieldConfig[] {
	const { exclude = [], include, fieldConfigs = {}, fieldOrder } = options;

	// Get all fields from the schema
	let fields = Array.from(schema.fields);

	// Apply include/exclude filters with path support and filter out read-only fields
	fields = fields.filter((field) => {
		// Filter out read-only fields
		if (
			hasOption(field, property) &&
			getOption(field, property)?.readOnly === true
		) {
			return false;
		}

		const fieldName = field.jsonName || field.localName || field.name;
		const fieldPath = parentPath ? `${parentPath}.${fieldName}` : fieldName;

		// Check exclusion
		if (exclude.some((p) => fieldPath === p || fieldPath.startsWith(p + '.')))
			return false;

		// Check inclusion if specified
		if (include?.length) {
			return include.some(
				(p) => fieldPath === p || fieldPath.startsWith(p + '.')
			);
		}

		return true;
	});

	// Group fields by oneof to track which ones have been processed
	const oneofGroups = new Map<string, DescField[]>();
	fields.forEach((field) => {
		if (field.oneof) {
			const group = oneofGroups.get(field.oneof.name) || [];
			group.push(field);
			oneofGroups.set(field.oneof.name, group);
		}
	});

	// Map fields to form configurations
	const formFields: FormFieldConfig[] = [];
	const processedOneofs = new Set<string>();

	fields.forEach((field) => {
		const fieldName = field.jsonName || field.localName || field.name;
		const fieldPath = parentPath ? `${parentPath}.${fieldName}` : fieldName;

		// If this field is part of a oneof that hasn't been processed yet
		if (field.oneof && !processedOneofs.has(field.oneof.name)) {
			processedOneofs.add(field.oneof.name);
			const oneofFields = oneofGroups.get(field.oneof.name)!;

			// Create a special field config that represents the oneof group
			const oneofName = field.oneof.localName || field.oneof.name;
			const oneofConfig: FormFieldConfig = {
				name: oneofName,
				label:
					checkPathInObj(options.labelMap, oneofName) ||
					formatFieldLabel(field.oneof.localName),
				type: 'custom',
				required: isProtoOneofRequired(field.oneof) || undefined,
				fieldDescriptor: {
					fieldKind: 'oneof' as string,
					oneof: { name: field.oneof.name, fields: oneofFields }
				} as DescField
			};

			formFields.push(oneofConfig);
		} else if (!field.oneof) {
			// Regular field
			const baseConfig = mapFieldToFormConfig(field, options, fieldPath);
			const wildcardConfig = Object.entries(fieldConfigs).find(
				([pattern]) =>
					pattern !== fieldPath && matchesPattern(pattern, fieldPath)
			)?.[1];
			const customConfig = { ...wildcardConfig, ...fieldConfigs[fieldPath] };

			formFields.push({
				...baseConfig,
				...customConfig
			} as FormFieldConfig);
		}
	});

	// Apply custom field order if specified
	if (fieldOrder && fieldOrder.length > 0) {
		const orderedFields: FormFieldConfig[] = [];
		const remainingFields = [...formFields];
		fieldOrder.forEach((fieldName) => {
			const fieldIndex = remainingFields.findIndex((f) => f.name === fieldName);
			if (fieldIndex !== -1) {
				orderedFields.push(remainingFields[fieldIndex]);
				remainingFields.splice(fieldIndex, 1);
			}
		});

		// Add any remaining fields
		return [...orderedFields, ...remainingFields];
	}

	return formFields;
}

// Map a protobuf field to a form field
export function mapFieldToFormConfig(
	field: DescField,
	options: FormOptions = {},
	fieldPath: string = ''
): FormFieldConfig {
	const fieldName = field.jsonName || field.name;
	const config: FormFieldConfig = {
		name: fieldName,
		label:
			checkPathInObj(options.labelMap, fieldPath) ||
			formatFieldLabel(field.name),
		type: 'text',
		required: isProtoFieldRequired(field) || undefined,
		fieldDescriptor: field
	};

	// Map derived to form types
	const derivedType = deriveFieldType(field);

	switch (derivedType) {
		case 'int':
		case 'double':
			config.type = 'number';
			config.defaultValue = undefined;
			break;
		case 'bool':
			config.type = 'checkbox';
			config.defaultValue = false;
			break;
		case 'string': {
			const name = field.name.toLowerCase();
			config.type =
				name.includes('description') || name.includes('notes')
					? 'textarea'
					: 'text';
			config.defaultValue = '';
			break;
		}
		case 'bytes':
			config.type = 'text';
			config.defaultValue = '';
			break;
		case 'enum':
			if (field.enum) {
				config.type = 'select';
				config.options = getEnumOptions(field.enum);
				config.defaultValue = undefined;
			}
			break;
		case 'duration':
			config.type = 'duration';
			config.defaultValue = '0s';
			break;
		case 'timestamp':
			config.type = 'timestamp';
			config.defaultValue = new Date().toISOString();
			break;
		default:
			// Handle message types and oneofs that aren't timestamp/duration
			if (field.fieldKind === 'message' || field.oneof) {
				config.type = 'custom';
				config.fieldOptions = options;
				config.defaultValue = {};
			}
	}

	// Format list types
	if (field.fieldKind === 'list') {
		// Check if it's a list of enums
		if (field.listKind === 'enum' && field.enum) {
			config.type = 'array';
			config.options = getEnumOptions(field.enum);
			config.defaultValue = [];
		} else if (field.listKind === 'message' && field.message) {
			config.type = 'array';
			config.fieldOptions = options;
			config.defaultValue = [];
			config.fieldDescriptor = field;
			const messageFields = generateFormFields(
				field.message,
				options,
				fieldPath
			);
			const defaultItem: Record<string, unknown> = {};
			messageFields.forEach((messageField) => {
				if (messageField.defaultValue !== undefined) {
					defaultItem[messageField.name] = messageField.defaultValue;
				}
			});
			config.defaultItemValue = defaultItem;
		} else {
			config.child = { ...config } as FormFieldConfig;
			config.type = 'array';
			config.fieldOptions = options;
		}
	}

	return config;
}

// Case-police dicts for best effort acronym casing
const CASINGS: Record<string, string> = { ...abbreviates, ...general, ...pki };

function formatLabelWord(word: string): string {
	const lower = word.toLowerCase();
	const known = CASINGS[lower];
	if (known) {
		return known;
	}
	// Plural acronyms keep a lowercase trailing s
	const singular = lower.endsWith('s') && CASINGS[lower.slice(0, -1)];
	if (singular) {
		return singular + 's';
	}
	return word.charAt(0).toUpperCase() + word.slice(1);
}

export function formatFieldLabel(fieldName: string): string {
	return fieldName
		.split('_')
		.flatMap((part) => (CASINGS[part.toLowerCase()] ? part : _.words(part)))
		.map(formatLabelWord)
		.join(' ');
}

// Converts a decoded message into a plain object usable as create() init data.
// Messages carry `$typeName`, so spreading one and deleting keys produces a
// "message" with undefined fields — create() then skips defaults and toJson()
// throws. Stripping metadata recursively makes create() re-initialize properly.
export function messageToPlainData<T>(value: T): T {
	if (value === null || typeof value !== 'object') return value;
	if (value instanceof Uint8Array) return value;
	if (typeof File !== 'undefined' && value instanceof File) return value;
	if (Array.isArray(value)) return value.map(messageToPlainData) as T;
	const out: Record<string, unknown> = {};
	for (const [key, v] of Object.entries(value)) {
		if (key === '$typeName' || key === '$unknown') continue;
		out[key] = messageToPlainData(v);
	}
	return out as T;
}

// Over engineered bool filter for expanding collapsed/unselected fields
export function hasSignificantValue(value: unknown): boolean {
	if (value === undefined || value === null) return false;
	if (typeof value === 'boolean') return value;
	if (typeof value === 'number') return value !== 0;
	if (typeof value === 'bigint') return value !== 0n;
	if (typeof value === 'string') return value !== '' && value !== '0s';
	if (Array.isArray(value)) return value.some(hasSignificantValue);
	if (value instanceof Date) return true;
	if (typeof value === 'object') {
		return Object.values(value).some(hasSignificantValue);
	}
	return true;
}
