import type { DescMessage } from '@bufbuild/protobuf';
import * as _ from 'lodash-es';
import type { ZodValidationSchema } from 'sveltekit-superforms/adapters';
import * as z from 'zod/v4';

import type {
	AnySchemas,
	FieldConditionFn
} from '#lib/types/components/form.svelte';
import { generateFormFields, matchesPattern } from '#lib/utils/protobuf-forms';

// Zod validation on form state
export function createConditionalSchema(
	baseSchema: ZodValidationSchema,
	conditionsMap?: Record<string, FieldConditionFn>,
	anyFields?: Record<
		string,
		(formData: Record<string, unknown>) => DescMessage | AnySchemas | undefined
	>
): ZodValidationSchema {
	if ((!conditionsMap && !anyFields) || !(baseSchema instanceof z.ZodObject)) {
		return baseSchema;
	}

	return baseSchema.superRefine((data, ctx) => {
		if (conditionsMap) {
			for (const [fieldPath, conditionFn] of Object.entries(conditionsMap)) {
				const fieldValue = getFieldValue(data as never, fieldPath);
				const result = conditionFn(data as Record<string, unknown>, fieldValue);

				if (!result) continue;

				// Skip validation if field is not visible
				if (result.visible === false) continue;

				// Check required condition
				if (result.required && isFieldEmpty(fieldValue)) {
					ctx.addIssue({
						code: z.ZodIssueCode.custom,
						message: `This field is required`,
						path: fieldPath.split('.')
					});
				}

				// Custom validation
				if (result.validate) {
					const error = result.validate(fieldValue);
					if (error) {
						ctx.addIssue({
							code: 'custom',
							message: error,
							path: fieldPath.split('.')
						});
					}
				}
			}
		}

		// Validate resolved zod schemas
		if (anyFields) {
			for (const [fieldPattern, resolver] of Object.entries(anyFields)) {
				for (const fieldPath of expandFieldPattern(
					data as Record<string, unknown>,
					fieldPattern
				)) {
					const resolved = resolver({
						...(data as Record<string, unknown>),
						_fieldPath: fieldPath
					});
					if (!resolved) continue;

					const fieldValue = getFieldValue(data as never, fieldPath);
					const pathSegments = toPathSegments(fieldPath);

					const zodSchema = _.get(resolved, 'zodSchema') as
						z.ZodType | undefined;
					if (zodSchema) {
						if (isFieldEmpty(fieldValue)) continue;
						const result = zodSchema.safeParse(fieldValue);
						if (!result.success) {
							for (const issue of result.error.issues) {
								ctx.addIssue({
									...issue,
									path: [...pathSegments, ...issue.path.map(String)]
								});
							}
						}
						continue;
					}

					const formSchema = _.get(resolved, 'formSchema', resolved) as
						DescMessage | undefined;
					if (formSchema?.kind !== 'message') continue;
					for (const issue of requiredFieldIssues(formSchema, fieldValue)) {
						ctx.addIssue({
							code: 'custom',
							message: issue.message,
							path: [...pathSegments, issue.field]
						});
					}
				}
			}
		}
	});
}

// Required field violations for anypb
function requiredFieldIssues(
	schema: DescMessage,
	value: unknown
): { field: string; message: string }[] {
	const data = (value ?? {}) as Record<string, unknown>;
	const issues: { field: string; message: string }[] = [];
	for (const field of generateFormFields(schema)) {
		if (!field.required) continue;
		const oneof = field.fieldDescriptor?.oneof;
		if (oneof) {
			const members = oneof.fields.map((f) => f.jsonName || f.name);
			if (members.every((m) => isFieldEmpty(data[m]))) {
				issues.push({
					field: members[0],
					message: 'One of these fields is required'
				});
			}
		} else if (isFieldEmpty(data[field.name])) {
			issues.push({ field: field.name, message: 'This field is required' });
		}
	}
	return issues;
}

// Expand anyFields key to the concrete data path(s)
function expandFieldPattern(
	data: Record<string, unknown>,
	pattern: string
): string[] {
	if (!pattern.includes('*')) return [pattern];
	const paths: string[] = [];
	const walk = (value: unknown, path: string, depth: number) => {
		if (depth > 6 || value === null || typeof value !== 'object') return;
		if (Array.isArray(value)) {
			value.forEach((item, i) => walk(item, `${path}[${i}]`, depth + 1));
			return;
		}
		for (const [key, child] of Object.entries(
			value as Record<string, unknown>
		)) {
			const childPath = path ? `${path}.${key}` : key;
			if (matchesPattern(pattern, childPath)) paths.push(childPath);
			walk(child, childPath, depth + 1);
		}
	};
	walk(data, '', 0);
	return paths;
}

function toPathSegments(path: string): Array<string | number> {
	const segments: Array<string | number> = [];
	for (const segment of path.split('.')) {
		const arrayMatch = segment.match(/^(.+)\[(\d+)\]$/);
		if (arrayMatch) {
			segments.push(arrayMatch[1], parseInt(arrayMatch[2], 10));
		} else {
			segments.push(segment);
		}
	}
	return segments;
}

// Dot notation pathing
export function getFieldValue(obj: unknown, path: string): unknown {
	const segments = path.split('.');
	let current = obj as never;

	for (const segment of segments) {
		const arrayMatch = segment.match(/^(.+)\[(\d+)\]$/);
		if (arrayMatch) {
			const [, fieldName, index] = arrayMatch;
			current = current?.[fieldName]?.[parseInt(index, 10)];
		} else if (segment.match(/^\[(\d+)\]$/)) {
			const index = parseInt(segment.slice(1, -1), 10);
			current = current?.[index];
		} else {
			current = current?.[segment];
		}

		if (current === undefined) break;
	}

	return current;
}

function isFieldEmpty(value: unknown): boolean {
	return (
		value === undefined ||
		value === null ||
		value === '' ||
		(Array.isArray(value) && value.length === 0) ||
		(typeof value === 'object' && Object.keys(value).length === 0)
	);
}

// Superforms error leaves contain message arrays; intermediate nodes are objects.
export function applyValidationIssues(
	errors: Record<string, unknown>,
	issues: readonly z.core.$ZodIssue[]
) {
	for (const issue of issues) {
		if (issue.path.length === 0) continue;
		const key = issue.path.map(String).join('.');
		if (!_.get(errors, key)) _.setWith(errors, key, [issue.message], Object);
	}
}
