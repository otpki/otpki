import * as asn1js from 'asn1js';
import * as pkijs from 'pkijs';

import type {
	SANAttributeJson,
	SANAttrTypeJson,
	SubjectDNAttributeJson,
	SubjectDNAttrTypeJson
} from '#proto/otpki/common/x509/v1/x509_pb';

import {
	computeThumbprint,
	formatHex,
	getOidName,
	getPublicKeyInfo,
	type ParsedExtension,
	type ParsedName,
	type ParsedPublicKey,
	type ParsedSignature,
	parseExtension,
	parseName
} from './certificate-parser';

export type { ParsedExtension, ParsedName, ParsedPublicKey, ParsedSignature };

export interface ParsedAttribute {
	oid: string;
	name: string;
	values: string[];
}

export interface ParsedCSR {
	version: number;
	subject: ParsedName;
	publicKey: ParsedPublicKey;
	signature: ParsedSignature;
	extensions: ParsedExtension[];
	attributes: ParsedAttribute[];
	thumbprints: {
		sha1: string;
		sha256: string;
	};
	endEntityDefaults: {
		email?: string;
		displayName?: string;
		providerConfig?: {
			'@type': string;
			subjectDnAttributes?: SubjectDNAttributeJson[];
			subjectAlternativeNameAttributes?: SANAttributeJson[];
		};
	};
}

function parseAttributes(csr: pkijs.CertificationRequest): {
	attributes: ParsedAttribute[];
	extensions: ParsedExtension[];
} {
	const attributes: ParsedAttribute[] = [];
	const extensions: ParsedExtension[] = [];

	if (!csr.attributes) {
		return { attributes, extensions };
	}

	for (const attr of csr.attributes) {
		const oid = attr.type;
		if (oid === '1.2.840.113549.1.9.14') {
			// Extensions
			try {
				for (const attrValue of attr.values) {
					const exts = new pkijs.Extensions({ schema: attrValue });
					for (const ext of exts.extensions) {
						extensions.push(parseExtension(ext));
					}
				}
			} catch {
				// Ignore parse errors
			}
		} else {
			const values: string[] = [];
			for (const attrValue of attr.values) {
				try {
					const valueStr =
						attrValue.valueBlock?.value?.toString?.() ||
						attrValue.valueBlock?.toString?.() ||
						formatHex(new Uint8Array(attrValue.valueBeforeDecodeView));
					values.push(valueStr);
				} catch {
					values.push('[Unable to parse]');
				}
			}
			attributes.push({
				oid,
				name: getOidName(oid),
				values
			});
		}
	}

	return { attributes, extensions };
}

export async function parseCSRDer(der: Uint8Array): Promise<ParsedCSR> {
	const buffer = new ArrayBuffer(der.length);
	new Uint8Array(buffer).set(der);
	const asn1 = asn1js.fromBER(buffer);
	if (asn1.offset === -1) {
		throw new Error('Failed to parse DER data');
	}

	const csr = new pkijs.CertificationRequest({ schema: asn1.result });

	const version = csr.version + 1; // Version is 0-indexed
	const subject = parseName(csr.subject);
	const publicKey = getPublicKeyInfo(csr.subjectPublicKeyInfo);

	const signatureAlgorithmOid = csr.signatureAlgorithm.algorithmId;
	const signature: ParsedSignature = {
		algorithm: getOidName(signatureAlgorithmOid),
		rawAlgorithmOid: signatureAlgorithmOid
	};

	const { attributes, extensions } = parseAttributes(csr);

	// Map subject DN into reusable end entity defaults.
	const dnFieldMap: [keyof ParsedName, SubjectDNAttrTypeJson][] = [
		['commonName', 'SUBJECT_DN_ATTR_TYPE_COMMON_NAME'],
		['organization', 'SUBJECT_DN_ATTR_TYPE_ORGANIZATION'],
		['organizationalUnit', 'SUBJECT_DN_ATTR_TYPE_ORGANIZATIONAL_UNIT'],
		['country', 'SUBJECT_DN_ATTR_TYPE_COUNTRY'],
		['state', 'SUBJECT_DN_ATTR_TYPE_PROVINCE'],
		['locality', 'SUBJECT_DN_ATTR_TYPE_LOCALITY'],
		['serialNumber', 'SUBJECT_DN_ATTR_TYPE_SERIAL_NUMBER'],
		['emailAddress', 'SUBJECT_DN_ATTR_TYPE_EMAIL']
	];
	const subjectDnAttributes: SubjectDNAttributeJson[] = [];
	for (const [field, attrType] of dnFieldMap) {
		const val = subject[field];
		if (!val) continue;
		for (const v of Array.isArray(val) ? val : [val]) {
			subjectDnAttributes.push({
				attributeType: attrType,
				attributeValue: v as string,
				oid: ''
			});
		}
	}

	// Map SAN into reusable end entity defaults.
	const sanTypeMap: Record<string, SANAttrTypeJson> = {
		DNS: 'SAN_ATTR_TYPE_DNS_NAME',
		Email: 'SAN_ATTR_TYPE_EMAIL_ADDRESS',
		'IP Address': 'SAN_ATTR_TYPE_IP_ADDRESS',
		URI: 'SAN_ATTR_TYPE_URI'
	};
	const sanExt = extensions.find((e) => e.oid === '2.5.29.17');
	const subjectAlternativeNameAttributes: SANAttributeJson[] = [];
	if (sanExt && Array.isArray(sanExt.value)) {
		for (const entry of sanExt.value as { type: string; value: string }[]) {
			const attrType = sanTypeMap[entry.type];
			if (attrType) {
				subjectAlternativeNameAttributes.push({
					attributeType: attrType,
					attributeValue: entry.value,
					oid: ''
				});
			}
		}
	}

	const email =
		subject.emailAddress ||
		subjectAlternativeNameAttributes.find(
			(a) => a.attributeType === 'SAN_ATTR_TYPE_EMAIL_ADDRESS'
		)?.attributeValue;

	const providerConfig: ParsedCSR['endEntityDefaults']['providerConfig'] = {
		'@type':
			'type.googleapis.com/otpki.public.plugin.certificate_authority.x509.v1.EndEntityConfig',
		...(subjectDnAttributes.length > 0 && { subjectDnAttributes }),
		...(subjectAlternativeNameAttributes.length > 0 && {
			subjectAlternativeNameAttributes
		})
	};

	const endEntityDefaults: ParsedCSR['endEntityDefaults'] = {
		...(email && { email }),
		...(subject.commonName && { displayName: subject.commonName }),
		providerConfig
	};

	const [sha1Thumbprint, sha256Thumbprint] = await Promise.all([
		computeThumbprint(der, 'SHA-1'),
		computeThumbprint(der, 'SHA-256')
	]);

	return {
		version,
		subject,
		publicKey,
		signature,
		extensions,
		attributes,
		thumbprints: {
			sha1: sha1Thumbprint,
			sha256: sha256Thumbprint
		},
		endEntityDefaults
	};
}
