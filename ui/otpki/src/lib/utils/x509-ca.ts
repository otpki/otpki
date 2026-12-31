export interface AuthorityConfigInput extends Record<string, unknown> {
	subjectAlternativeNameAttributes?: Record<string, unknown>[];
}

export function splitSanAttributeValues(
	providerConfig: AuthorityConfigInput
): void {
	const attrs = providerConfig.subjectAlternativeNameAttributes;
	if (!attrs) return;
	for (const attr of attrs) {
		if (
			attr.attributeType === 'SAN_ATTR_TYPE_HW_MODULE' &&
			typeof attr.attributeValue === 'string'
		) {
			const idx = attr.attributeValue.indexOf(';');
			if (idx > 0) {
				attr.oid = attr.attributeValue.slice(0, idx);
				attr.attributeValue = attr.attributeValue.slice(idx + 1);
			}
		}
	}
}

export function joinSanAttributeValues(
	providerConfig: AuthorityConfigInput
): void {
	const attrs = providerConfig.subjectAlternativeNameAttributes;
	if (!attrs) return;
	for (const attr of attrs) {
		if (
			attr.attributeType === 'SAN_ATTR_TYPE_HW_MODULE' &&
			typeof attr.attributeValue === 'string' &&
			typeof attr.oid === 'string' &&
			attr.oid.length > 0
		) {
			attr.attributeValue = `${attr.oid};${attr.attributeValue}`;
			attr.oid = '';
		}
	}
}
