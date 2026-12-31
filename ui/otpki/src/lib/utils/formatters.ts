import {
	type DescMessage,
	type MessageShape,
	toJsonString
} from '@bufbuild/protobuf';
import {
	type Timestamp,
	timestampDate,
	timestampFromDate,
	timestampFromMs,
	timestampMs
} from '@bufbuild/protobuf/wkt';

import { registry } from '#gen/registry';
import type { Certificate } from '#proto/otpki/common/core/certificate/v1/certificate_pb';
import {
	type Name,
	SubjectDNAttrType
} from '#proto/otpki/common/x509/v1/x509_pb';

export function stringifyProto<T extends DescMessage>(
	schema: T,
	message: MessageShape<T>
): string {
	return toJsonString(schema, message, {
		prettySpaces: 2,
		enumAsInteger: false,
		useProtoFieldName: false,
		alwaysEmitImplicit: true,
		registry
	});
}

export function formatSerialNumber(serialNumber: Uint8Array): string {
	return Array.from(serialNumber)
		.map((byte) => byte.toString(16).padStart(2, '0').toUpperCase())
		.join(':');
}

export function formatDN(dn: Name): string {
	if (!dn) return 'Unknown';
	const parts = [];
	if (dn.commonName) parts.push(`CN=${dn.commonName}`);
	if (dn.organization?.length) parts.push(`O=${dn.organization[0]}`);
	if (dn.organizationalUnit?.length)
		parts.push(`OU=${dn.organizationalUnit[0]}`);
	if (dn.country?.length) parts.push(`C=${dn.country[0]}`);
	return parts.join(', ') || 'Unknown';
}

export function getShortName(cert: Certificate): string {
	return cert.displayName || cert.subjectDisplay || `Certificate ${cert.id}`;
}

export function formatDate(timestamp?: Timestamp): string {
	if (!timestamp) return 'N/A';
	const date = timestampDate(timestamp);
	return date.toLocaleDateString('en-US', {
		year: 'numeric',
		month: 'short',
		day: 'numeric',
		hour: '2-digit',
		minute: '2-digit'
	});
}

const REL_MINUTE = 60_000;
const REL_HOUR = 3_600_000;
const REL_DAY = 86_400_000;

// Compact relative time for feeds/timelines ("5m ago", "in 2h"); falls
// back to the absolute date beyond a week
export function formatRelativeTime(timestamp?: Timestamp): string {
	if (!timestamp) return 'N/A';
	const diff = timestampMs(timestamp) - Date.now();
	const abs = Math.abs(diff);
	if (abs < 45_000) return 'just now';
	const direction = diff < 0 ? 'ago' : 'from now';
	if (abs < REL_HOUR)
		return `${Math.max(1, Math.round(abs / REL_MINUTE))}m ${direction}`;
	if (abs < REL_DAY) return `${Math.round(abs / REL_HOUR)}h ${direction}`;
	if (abs < 7 * REL_DAY) return `${Math.round(abs / REL_DAY)}d ${direction}`;
	return formatDate(timestamp);
}

export function sanitizeFilename(name: string): string {
	return name.replace(/[^a-zA-Z0-9._-]/g, '_');
}

export function derToPem(
	der: Uint8Array,
	type: string = 'CERTIFICATE REQUEST'
): string {
	const base64 = btoa(String.fromCharCode(...der));

	// 64 char per line wrap
	const wrappedBase64 = base64.match(/.{1,64}/g)?.join('\n') ?? base64;
	return `-----BEGIN ${type}-----\n${wrappedBase64}\n-----END ${type}-----\n`;
}

export function pemToDer(data: Uint8Array): Uint8Array {
	let txt;
	try {
		txt = new TextDecoder().decode(data);
		if (!txt.includes('-----BEGIN')) {
			return data;
		}
	} catch {
		return data;
	}

	const base64 =
		txt // Need to parse out <content> between header/footer
			.match(/-----BEGIN [^\n]*-----\n([\s\S]*?)\n-----END [^\n]*-----/)?.[1]
			?.replace(/\n/g, '') ?? '';

	// bas64 decode
	const binaryString = atob(base64);
	const bytes = new Uint8Array(binaryString.length);
	for (let i = 0; i < binaryString.length; i++) {
		bytes[i] = binaryString.charCodeAt(i);
	}
	return bytes;
}

export const goZeroTime = -62135596800000;
export const goZeroTimeISOStr = timestampDate(
	timestampFromMs(goZeroTime)
).toISOString();
export const noExpirationTime = Date.UTC(9999, 11, 31, 23, 59, 59);
export const noExpirationTimeISOStr = new Date(noExpirationTime).toISOString();
export function isZeroTimestamp(isoString: string | null | undefined): boolean {
	if (!isoString) return true;
	try {
		const date = new Date(isoString);
		return (
			isNaN(date.getTime()) ||
			timestampMs(timestampFromDate(date)) === goZeroTime
		);
	} catch {
		return true;
	}
}

export function isNoExpirationTimestamp(
	isoString: string | null | undefined
): boolean {
	if (!isoString) return false;
	try {
		const date = new Date(isoString);
		return !isNaN(date.getTime()) && date.getTime() === noExpirationTime;
	} catch {
		return false;
	}
}

// Profile / cert subject
type DnAttribute = { attributeType: SubjectDNAttrType; attributeValue: string };

// Get attr from dn attributes
function getSubjectDnAttribute(
	subjectDn: DnAttribute[] | undefined,
	attrType: SubjectDNAttrType
): string | undefined {
	return subjectDn?.find((attr) => attr.attributeType === attrType)
		?.attributeValue;
}

// Get cn from dn attributes
export function getSubjectDnCommonName(
	subjectDn: DnAttribute[] | undefined
): string | undefined {
	return getSubjectDnAttribute(
		subjectDn,
		SubjectDNAttrType.SUBJECT_DN_ATTR_TYPE_COMMON_NAME
	);
}
