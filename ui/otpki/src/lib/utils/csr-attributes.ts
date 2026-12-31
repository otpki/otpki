import type { FieldConditionResult } from '#lib/types/components/form.svelte';

export type CsrAttr = {
	attributeType?: unknown;
	attributeValue?: unknown;
	oid?: unknown;
};
export type ProfileSlot = CsrAttr & {
	modifiable?: boolean;
	required?: boolean;
};

// Attribute identity mirrors the backend's slot matching: oid only
// distinguishes the OID-typed attributes; other types match on type alone.
const OID_KEYED_TYPES = new Set([
	'SUBJECT_DN_ATTR_TYPE_OID',
	'SAN_ATTR_TYPE_OID'
]);
function attrMatches(
	attr: CsrAttr,
	attributeType: unknown,
	oid: unknown
): boolean {
	if (attr?.attributeType !== attributeType) return false;
	if (typeof attributeType === 'string' && OID_KEYED_TYPES.has(attributeType)) {
		return (attr?.oid ?? '') === (oid ?? '');
	}
	return true;
}

export function attributes(value: unknown): CsrAttr[] {
	return Array.isArray(value)
		? value.filter((item) => typeof item === 'object' && item !== null)
		: [];
}

function matchSlots(
	values: CsrAttr[],
	slots: ProfileSlot[]
): (CsrAttr | undefined)[] {
	const remaining = values.filter((value) => value.attributeValue);
	// Reserve fixed values before consuming repeated types in modifiable slots.
	for (const slot of slots) {
		if (slot.modifiable || !slot.attributeValue) continue;
		const index = remaining.findIndex(
			(attr) =>
				attrMatches(attr, slot.attributeType, slot.oid) &&
				attr.attributeValue === slot.attributeValue
		);
		if (index !== -1) remaining.splice(index, 1);
	}
	return slots.map((slot) => {
		if (!slot.modifiable) return undefined;
		const index = remaining.findIndex((attr) =>
			attrMatches(attr, slot.attributeType, slot.oid)
		);
		return index === -1 ? undefined : remaining.splice(index, 1)[0];
	});
}

export function applyProfileSlots(
	slots: ProfileSlot[],
	existing: CsrAttr[],
	incoming: CsrAttr[] = []
): CsrAttr[] {
	const aligned =
		existing.length === slots.length &&
		slots.every((slot, index) =>
			attrMatches(existing[index], slot.attributeType, slot.oid)
		);
	const current = aligned ? existing : matchSlots(existing, slots);
	const requested = matchSlots(incoming, slots);
	return slots.map((slot, index) => {
		const source = slot.modifiable
			? (requested[index] ?? current[index] ?? slot)
			: slot;
		return {
			attributeType: slot.attributeType,
			attributeValue: source.attributeValue ?? '',
			oid: source.oid || slot.oid || ''
		};
	});
}

export function mergeAttributes(
	existing: CsrAttr[],
	incoming: CsrAttr[] | undefined,
	policy: FieldConditionResult['props']
): CsrAttr[] {
	if (
		policy?.csrImportAllowed !== true ||
		!incoming?.length ||
		(policy.csrImportOnlyWhenEmpty && existing.length > 0)
	)
		return existing;
	const slots = attributes(policy.allowedItems);
	return slots.length ? applyProfileSlots(slots, existing, incoming) : incoming;
}
