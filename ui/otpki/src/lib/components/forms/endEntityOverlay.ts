import { create, type MessageInitShape, toJson } from '@bufbuild/protobuf';
import * as _ from 'lodash-es';

import { registry } from '#gen/registry';
import type { QueryClient } from '#lib/pki-query';
import type {
	FieldConditionFn,
	FormOptions
} from '#lib/types/components/form.svelte';
import { RESET_TO_DEFAULT } from '#lib/utils/form-conditions';
import { isZeroTimestamp } from '#lib/utils/formatters';
import { getFieldValue } from '#lib/utils/zod-conditions';
import {
	type EndEntity,
	EndEntitySchema
} from '#proto/otpki/common/core/end_entity/v1/end_entity_pb';

// EE fields that stay fixed on re-enrollment
// (password here is the enrollment credential field, not the EE's own)
export const EE_OVERLAY_EXCLUDE = new Set([
	'id',
	'loginId',
	'password',
	'passwordClear',
	'status',
	'remainingRequests',
	'createdAt',
	'updatedAt',
	'providerId'
]);

// mask paths want proto names, form uses jsonNames
const EE_NAME_MAP = new Map(
	EndEntitySchema.fields.map((f) => [f.jsonName || f.name, f.name])
);
const EE_FIELD_MAP = new Map(
	EndEntitySchema.fields.map((f) => [f.jsonName || f.name, f])
);

// unset EE fields come back as proto zero values:
// '0s' for durations, year 1 or missing for timestamps
export const isProtoZeroValue = (key: string, value: unknown): boolean => {
	if (value === undefined || value === null || value === '') return true;
	const field = EE_FIELD_MAP.get(key);
	const typeName =
		field?.fieldKind === 'message' ? field.message?.typeName : undefined;
	if (typeName === 'google.protobuf.Duration') return value === '0s';
	if (typeName === 'google.protobuf.Timestamp')
		return isZeroTimestamp(value as string);
	return false;
};

// a field the profile hides, disables, or force fills cant hold a user edit,
// so a diff there is evaluator noise not an override
export function isFieldLockedByCondition(
	conditionsMap: Record<string, FieldConditionFn> | undefined,
	key: string,
	data: Record<string, unknown>,
	queryClient: QueryClient | undefined,
	fieldOptions: FormOptions | undefined
): boolean {
	const fn = conditionsMap?.[key];
	if (!fn) return false;
	try {
		const result =
			fn(data, getFieldValue(data, key), queryClient, fieldOptions) ?? {};
		if (result.visible === false || result.disabled === true) return true;
		// empty field gets whatever the condition injects as the default
		const injected = fn(data, undefined, queryClient, fieldOptions)?.value;
		return (
			injected !== undefined &&
			injected !== RESET_TO_DEFAULT &&
			_.isEqual(getFieldValue(data, key), injected)
		);
	} catch {
		return false;
	}
}

// diff the saved EE against the form values to get the update overlay.
// compares proto json so enums, timestamps, and Any values compare right.
// isLocked skips fields the profile conditions control
export function buildEndEntityOverlay(
	persisted: EndEntity | undefined,
	transformedValues: Record<string, unknown>,
	isLocked: (jsonName: string) => boolean = () => false
): { overlay: Record<string, unknown>; maskPaths: string[] } {
	const overlay: Record<string, unknown> = {};
	const maskPaths: string[] = [];
	if (!persisted) return { overlay, maskPaths };

	const baseJson = toJson(EndEntitySchema, persisted, { registry }) as Record<
		string,
		unknown
	>;
	const formJson = toJson(
		EndEntitySchema,
		create(
			EndEntitySchema,
			transformedValues as MessageInitShape<typeof EndEntitySchema>
		),
		{ registry }
	) as Record<string, unknown>;

	const keys = new Set([...Object.keys(baseJson), ...Object.keys(formJson)]);
	for (const key of keys) {
		if (EE_OVERLAY_EXCLUDE.has(key) || isLocked(key)) continue;
		if (key in formJson) {
			if (_.isEqual(formJson[key], baseJson[key])) continue;
			if (
				isProtoZeroValue(key, formJson[key]) &&
				isProtoZeroValue(key, baseJson[key])
			)
				continue;
			maskPaths.push(EE_NAME_MAP.get(key) ?? key);
			overlay[key] = transformedValues[key];
		} else if (
			!isProtoZeroValue(key, baseJson[key]) &&
			transformedValues[key] === ''
		) {
			// '' means the user cleared a field that had a value.
			// undefined comes from condition resets, not a clear
			maskPaths.push(EE_NAME_MAP.get(key) ?? key);
			overlay[key] = transformedValues[key];
		}
	}
	return { overlay, maskPaths };
}
