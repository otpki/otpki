import * as z from 'zod/v4';

import { ISO_3166_ALPHA_2 } from '#lib/utils/iso-data';

const OID_REGEX = /^([0-2])((\.0)|(\.[1-9][0-9]*))*$/; // First arc 0-2, rest 0 or nums w/ no leading 0
const PRINTABLE_STRING_REGEX = /^[A-Za-z0-9 '()+,\-./:=?]*$/; // Letters, digits, space, '()+,-./:=?.
const DNS_LABEL_REGEX = /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/; // rfc 1035, alphnum start/end + 63 char max
const UPN_REGEX = /^[^\s@]+@[^\s@]+$/; // basically email without the tld
const KRB5_KPN_REGEX = /^[^@\s]+(\/[^@\s]+)*@[^@\s]+$/; // kerberos, ie: host/server.example.com@EXAMPLE.COM)
const HEX_REGEX = /^[0-9A-Fa-f]{2,}$/;

function isDnsName(value: string, allowWildcard = false): boolean {
	if (value.length > 253) return false;
	return value
		.split('.')
		.every(
			(label, i) =>
				(allowWildcard && i === 0 && label === '*') ||
				DNS_LABEL_REGEX.test(label)
		);
}

interface AttributeInput {
	// Not using proto type here because I need to match input
	attributeType: string;
	attributeValue?: string;
	oid?: string;
}

type Ctx = z.core.$RefinementCtx<AttributeInput>;

function valueIssue(ctx: Ctx, message: string) {
	ctx.addIssue({ code: 'custom', message, path: ['attributeValue'] });
}

function maxLength(ctx: Ctx, value: string, max: number) {
	if (value.length > max) {
		valueIssue(ctx, `Must be at most ${max} characters`);
	}
}

function checkOid(attr: AttributeInput, ctx: Ctx) {
	if (!attr.oid) {
		ctx.addIssue({ code: 'custom', message: 'OID is required', path: ['oid'] });
	} else if (!OID_REGEX.test(attr.oid)) {
		ctx.addIssue({
			code: 'custom',
			message: 'Must be a dotted decimal OID (example: 1.2.3.4)',
			path: ['oid']
		});
	}
}

export function validateSubjectDnAttribute(attr: AttributeInput, ctx: Ctx) {
	if (attr.attributeType === 'SUBJECT_DN_ATTR_TYPE_OID') {
		checkOid(attr, ctx);
	}

	const value = attr.attributeValue;
	if (!value) return;

	switch (attr.attributeType) {
		case 'SUBJECT_DN_ATTR_TYPE_COMMON_NAME':
		case 'SUBJECT_DN_ATTR_TYPE_ORGANIZATION':
		case 'SUBJECT_DN_ATTR_TYPE_ORGANIZATIONAL_UNIT':
			maxLength(ctx, value, 64);
			break;
		case 'SUBJECT_DN_ATTR_TYPE_COUNTRY':
			if (!ISO_3166_ALPHA_2.has(value)) {
				valueIssue(ctx, `${value} is not ISO 3166-1 country code`);
			}
			break;
		case 'SUBJECT_DN_ATTR_TYPE_LOCALITY':
		case 'SUBJECT_DN_ATTR_TYPE_PROVINCE':
		case 'SUBJECT_DN_ATTR_TYPE_STREET_ADDRESS':
			maxLength(ctx, value, 128);
			break;
		case 'SUBJECT_DN_ATTR_TYPE_POSTAL_CODE':
			maxLength(ctx, value, 40);
			break;
		case 'SUBJECT_DN_ATTR_TYPE_SERIAL_NUMBER':
			maxLength(ctx, value, 64);
			if (!PRINTABLE_STRING_REGEX.test(value)) {
				valueIssue(ctx, 'Only printable string characters are allowed');
			}
			break;
		case 'SUBJECT_DN_ATTR_TYPE_EMAIL':
			maxLength(ctx, value, 255);
			if (!z.email().safeParse(value).success) {
				valueIssue(ctx, 'Must be a valid email address');
			}
			break;
		case 'SUBJECT_DN_ATTR_TYPE_DOMAIN_COMPONENT':
			if (value.length > 63 || !DNS_LABEL_REGEX.test(value)) {
				valueIssue(ctx, 'Must be a single DNS label');
			}
			break;
	}
}

export function validateSanAttribute(attr: AttributeInput, ctx: Ctx) {
	if (attr.attributeType === 'SAN_ATTR_TYPE_OID') {
		checkOid(attr, ctx);
	}

	const value = attr.attributeValue;
	if (!value) return;

	switch (attr.attributeType) {
		case 'SAN_ATTR_TYPE_DNS_NAME':
			if (!isDnsName(value, true)) {
				valueIssue(ctx, 'Must be a valid DNS name (example: *.example.com)');
			}
			break;
		case 'SAN_ATTR_TYPE_EMAIL_ADDRESS':
			maxLength(ctx, value, 255);
			if (!z.email().safeParse(value).success) {
				valueIssue(ctx, 'Must be a valid email address');
			}
			break;
		case 'SAN_ATTR_TYPE_IP_ADDRESS':
			if (
				!z.ipv4().safeParse(value).success &&
				!z.ipv6().safeParse(value).success
			) {
				valueIssue(ctx, 'Must be a valid IPv4 or IPv6 address');
			}
			break;
		case 'SAN_ATTR_TYPE_URI':
			if (!z.url().safeParse(value).success) {
				valueIssue(
					ctx,
					'Must be a valid URI with a scheme (example: https://)'
				);
			}
			break;
		case 'SAN_ATTR_TYPE_MS_UPN':
			if (!UPN_REGEX.test(value) || !isDnsName(value.split('@')[1] ?? '')) {
				valueIssue(ctx, 'Must be in user@domain format');
			}
			break;
		case 'SAN_ATTR_TYPE_KRB5_KPN':
			if (!KRB5_KPN_REGEX.test(value)) {
				valueIssue(ctx, 'Must be in principal@REALM format');
			}
			break;
		case 'SAN_ATTR_TYPE_HW_MODULE': {
			checkOid(attr, ctx);
			if (!value) {
				valueIssue(ctx, 'Hex serial value is required');
			} else if (!HEX_REGEX.test(value)) {
				valueIssue(ctx, 'Must be a valid hex string');
			}
			break;
		}
	}
}

const baseAttrShape = {
	attributeType: z.string().min(1, 'Attribute type is required'),
	attributeValue: z.string().optional(),
	oid: z.string().optional()
};

const profileAttrShape = {
	...baseAttrShape,
	required: z.boolean().optional(),
	modifiable: z.boolean().optional(),
	validation: z.boolean().optional(),
	regex: z.string().optional()
};

interface ProfileAttributeInput extends AttributeInput {
	validation?: boolean;
	regex?: string;
}

function validateProfileRegex( // For profile
	attr: ProfileAttributeInput,
	ctx: z.core.$RefinementCtx<ProfileAttributeInput>
) {
	if (attr.validation && !attr.regex) {
		ctx.addIssue({
			code: 'custom',
			message: 'Regex is required when validation is enabled',
			path: ['regex']
		});
	}
	if (attr.regex) {
		try {
			new RegExp(attr.regex);
		} catch {
			ctx.addIssue({
				code: 'custom',
				message: 'Must be a valid regular expression',
				path: ['regex']
			});
		}
	}
}

export const subjectDnAttributeSchema = z
	.object(baseAttrShape)
	.superRefine(validateSubjectDnAttribute);

export const sanAttributeSchema = z
	.object(baseAttrShape)
	.superRefine(validateSanAttribute);

export const profileSubjectDnAttributeSchema = z
	.object(profileAttrShape)
	.superRefine((attr, ctx) => {
		validateSubjectDnAttribute(attr, ctx);
		validateProfileRegex(attr, ctx);
	});

export const profileSanAttributeSchema = z
	.object(profileAttrShape)
	.superRefine((attr, ctx) => {
		validateSanAttribute(attr, ctx);
		validateProfileRegex(attr, ctx);
	});
