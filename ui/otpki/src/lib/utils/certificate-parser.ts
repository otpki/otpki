// @case-police-ignore cA
import * as asn1js from 'asn1js';
import * as pkijs from 'pkijs';

export interface ParsedName {
	commonName?: string;
	organization?: string[];
	organizationalUnit?: string[];
	country?: string[];
	state?: string[];
	locality?: string[];
	serialNumber?: string;
	emailAddress?: string;
	raw: string;
}

export interface ParsedExtension {
	oid: string;
	name: string;
	critical: boolean;
	value: unknown;
	rawValue?: string;
}

export interface ParsedValidity {
	notBefore: Date;
	notAfter: Date;
	isExpired: boolean;
	isNotYetValid: boolean;
	daysRemaining: number;
}

export interface ParsedPublicKey {
	algorithm: string;
	keySize?: number;
	curve?: string;
	rawAlgorithmOid: string;
}

export interface ParsedSignature {
	algorithm: string;
	rawAlgorithmOid: string;
}

export interface ParsedCertificate {
	version: number;
	serialNumber: string;
	subject: ParsedName;
	issuer: ParsedName;
	validity: ParsedValidity;
	publicKey: ParsedPublicKey;
	signature: ParsedSignature;
	extensions: ParsedExtension[];
	isSelfSigned: boolean;
	isCA: boolean;
	thumbprints?: {
		sha256: string;
	};
}

const OID_NAMES: Record<string, string> = {
	// Subject/Issuer DN attributes
	'2.5.4.3': 'Common Name',
	'2.5.4.6': 'Country',
	'2.5.4.7': 'Locality',
	'2.5.4.8': 'State/Province',
	'2.5.4.10': 'Organization',
	'2.5.4.11': 'Organizational Unit',
	'2.5.4.5': 'Serial Number',
	'1.2.840.113549.1.9.1': 'Email Address',

	// CSR Attributes
	'1.2.840.113549.1.9.14': 'Extension Request',
	'1.2.840.113549.1.9.7': 'Challenge Password',
	'1.2.840.113549.1.9.2': 'Unstructured Name',
	'1.2.840.113549.1.9.8': 'Unstructured Address',

	// Extensions
	'2.5.29.17': 'Subject Alternative Name',
	'2.5.29.15': 'Key Usage',
	'2.5.29.37': 'Extended Key Usage',
	'2.5.29.19': 'Basic Constraints',
	'2.5.29.14': 'Subject Key Identifier',
	'2.5.29.35': 'Authority Key Identifier',
	'2.5.29.31': 'CRL Distribution Points',
	'1.3.6.1.5.5.7.1.1': 'Authority Information Access',
	'2.5.29.32': 'Certificate Policies',
	'2.5.29.30': 'Name Constraints',
	'2.5.29.33': 'Policy Mappings',
	'2.5.29.36': 'Policy Constraints',
	'2.5.29.54': 'Inhibit Any-Policy',
	'2.5.29.46': 'Freshest CRL',
	'1.3.6.1.5.5.7.1.11': 'Subject Information Access',
	'2.5.29.9': 'Subject Directory Attributes',
	'1.3.6.1.4.1.311.21.7': 'Certificate Template Name (Microsoft)',
	'1.3.6.1.4.1.311.20.2': 'Certificate Template (Microsoft)',
	'1.3.6.1.5.5.7.48.1.5': 'OCSP No Check',
	'2.5.29.20': 'CRL Number',
	'2.5.29.27': 'Delta CRL Indicator',
	'2.5.29.28': 'Issuing Distribution Point',

	// Signature algorithms
	'1.2.840.113549.1.1.1': 'RSA',
	'1.2.840.113549.1.1.5': 'SHA-1 with RSA',
	'1.2.840.113549.1.1.11': 'SHA-256 with RSA',
	'1.2.840.113549.1.1.12': 'SHA-384 with RSA',
	'1.2.840.113549.1.1.13': 'SHA-512 with RSA',
	'1.2.840.113549.1.1.10': 'RSA-PSS',
	'1.3.6.1.5.5.7.6.30': 'RSA-PSS with SHAKE128',
	'1.3.6.1.5.5.7.6.31': 'RSA-PSS with SHAKE256',
	'2.16.840.1.101.3.4.3.14': 'SHA3-256 with RSA',
	'2.16.840.1.101.3.4.3.15': 'SHA3-384 with RSA',
	'2.16.840.1.101.3.4.3.16': 'SHA3-512 with RSA',
	'1.2.840.10045.4.3.2': 'ECDSA with SHA-256',
	'1.2.840.10045.4.3.3': 'ECDSA with SHA-384',
	'1.2.840.10045.4.3.4': 'ECDSA with SHA-512',
	'2.16.840.1.101.3.4.3.10': 'ECDSA with SHA3-256',
	'2.16.840.1.101.3.4.3.11': 'ECDSA with SHA3-384',
	'2.16.840.1.101.3.4.3.12': 'ECDSA with SHA3-512',
	'1.3.6.1.5.5.7.6.32': 'ECDSA with SHAKE128',
	'1.3.6.1.5.5.7.6.33': 'ECDSA with SHAKE256',
	'1.2.840.10045.2.1': 'EC Public Key',
	'1.3.101.112': 'Ed25519',
	'1.3.101.113': 'Ed448',

	// EC Curves
	'1.2.840.10045.3.1.1': 'P-192 (prime192v1)',
	'1.2.840.10045.3.1.2': 'prime192v2',
	'1.2.840.10045.3.1.3': 'prime192v3',
	'1.2.840.10045.3.1.4': 'prime239v1',
	'1.2.840.10045.3.1.5': 'prime239v2',
	'1.2.840.10045.3.1.6': 'prime239v3',
	'1.2.840.10045.3.1.7': 'P-256 (prime256v1)',
	'1.3.132.0.33': 'P-224 (secp224r1)',
	'1.3.132.0.34': 'P-384 (secp384r1)',
	'1.3.132.0.35': 'P-521 (secp521r1)',
	'1.3.132.0.31': 'secp192k1',
	'1.3.132.0.32': 'secp224k1',
	'1.3.132.0.10': 'secp256k1',
	'1.3.132.0.4': 'sect113r1',
	'1.3.132.0.5': 'sect113r2',
	'1.3.132.0.22': 'sect131r1',
	'1.3.132.0.23': 'sect131r2',
	'1.3.132.0.1': 'K-163 (sect163k1)',
	'1.3.132.0.2': 'sect163r1',
	'1.3.132.0.15': 'B-163 (sect163r2)',
	'1.3.132.0.24': 'sect193r1',
	'1.3.132.0.25': 'sect193r2',
	'1.3.132.0.26': 'K-233 (sect233k1)',
	'1.3.132.0.27': 'B-233 (sect233r1)',
	'1.3.132.0.3': 'sect239k1',
	'1.3.132.0.16': 'K-283 (sect283k1)',
	'1.3.132.0.17': 'B-283 (sect283r1)',
	'1.3.132.0.36': 'K-409 (sect409k1)',
	'1.3.132.0.37': 'B-409 (sect409r1)',
	'1.3.132.0.38': 'K-571 (sect571k1)',
	'1.3.132.0.39': 'B-571 (sect571r1)',
	'1.2.840.10045.3.0.1': 'c2pnb163v1',
	'1.2.840.10045.3.0.2': 'c2pnb163v2',
	'1.2.840.10045.3.0.3': 'c2pnb163v3',
	'1.2.840.10045.3.0.4': 'c2pnb176w1',
	'1.2.840.10045.3.0.5': 'c2tnb191v1',
	'1.2.840.10045.3.0.6': 'c2tnb191v2',
	'1.2.840.10045.3.0.7': 'c2tnb191v3',
	'1.2.840.10045.3.0.10': 'c2pnb208w1',
	'1.2.840.10045.3.0.11': 'c2tnb239v1',
	'1.2.840.10045.3.0.12': 'c2tnb239v2',
	'1.2.840.10045.3.0.13': 'c2tnb239v3',
	'1.2.840.10045.3.0.16': 'c2pnb272w1',
	'1.2.840.10045.3.0.17': 'c2pnb304w1',
	'1.2.840.10045.3.0.18': 'c2tnb359v1',
	'1.2.840.10045.3.0.19': 'c2pnb368w1',
	'1.2.840.10045.3.0.20': 'c2tnb431r1',

	// Brainpool
	'1.3.36.3.3.2.8.1.1.1': 'brainpoolP160r1',
	'1.3.36.3.3.2.8.1.1.2': 'brainpoolP160t1',
	'1.3.36.3.3.2.8.1.1.3': 'brainpoolP192r1',
	'1.3.36.3.3.2.8.1.1.4': 'brainpoolP192t1',
	'1.3.36.3.3.2.8.1.1.5': 'brainpoolP224r1',
	'1.3.36.3.3.2.8.1.1.6': 'brainpoolP224t1',
	'1.3.36.3.3.2.8.1.1.7': 'brainpoolP256r1',
	'1.3.36.3.3.2.8.1.1.8': 'brainpoolP256t1',
	'1.3.36.3.3.2.8.1.1.9': 'brainpoolP320r1',
	'1.3.36.3.3.2.8.1.1.10': 'brainpoolP320t1',
	'1.3.36.3.3.2.8.1.1.11': 'brainpoolP384r1',
	'1.3.36.3.3.2.8.1.1.12': 'brainpoolP384t1',
	'1.3.36.3.3.2.8.1.1.13': 'brainpoolP512r1',
	'1.3.36.3.3.2.8.1.1.14': 'brainpoolP512t1',

	// PQC
	'2.16.840.1.101.3.4.3.17': 'ML-DSA-44',
	'2.16.840.1.101.3.4.3.18': 'ML-DSA-65',
	'2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
	'2.16.840.1.101.3.4.3.20': 'SLH-DSA-SHA2-128s',
	'2.16.840.1.101.3.4.3.21': 'SLH-DSA-SHA2-128f',
	'2.16.840.1.101.3.4.3.22': 'SLH-DSA-SHA2-192s',
	'2.16.840.1.101.3.4.3.23': 'SLH-DSA-SHA2-192f',
	'2.16.840.1.101.3.4.3.24': 'SLH-DSA-SHA2-256s',
	'2.16.840.1.101.3.4.3.25': 'SLH-DSA-SHA2-256f',
	'2.16.840.1.101.3.4.3.26': 'SLH-DSA-SHAKE-128s',
	'2.16.840.1.101.3.4.3.27': 'SLH-DSA-SHAKE-128f',
	'2.16.840.1.101.3.4.3.28': 'SLH-DSA-SHAKE-192s',
	'2.16.840.1.101.3.4.3.29': 'SLH-DSA-SHAKE-192f',
	'2.16.840.1.101.3.4.3.30': 'SLH-DSA-SHAKE-256s',
	'2.16.840.1.101.3.4.3.31': 'SLH-DSA-SHAKE-256f',
	'1.3.6.1.4.1.2.267.7.4.4': 'Dilithium2',
	'1.3.6.1.4.1.2.267.7.6.5': 'Dilithium3',
	'1.3.6.1.4.1.2.267.7.8.7': 'Dilithium5',

	// Extended Key Usage
	'1.3.6.1.5.5.7.3.1': 'Server Authentication',
	'1.3.6.1.5.5.7.3.2': 'Client Authentication',
	'1.3.6.1.5.5.7.3.3': 'Code Signing',
	'1.3.6.1.5.5.7.3.4': 'Email Protection',
	'1.3.6.1.5.5.7.3.8': 'Time Stamping',
	'1.3.6.1.5.5.7.3.9': 'OCSP Signing',
	'1.3.6.1.4.1.311.10.3.3': 'Microsoft SGC',
	'2.16.840.1.113730.4.1': 'Netscape SGC'
};

const KEY_USAGE_FLAGS = [
	'Digital Signature',
	'Non-Repudiation',
	'Key Encipherment',
	'Data Encipherment',
	'Key Agreement',
	'Key Cert Sign',
	'CRL Sign',
	'Encipher Only',
	'Decipher Only'
];

export function getOidName(oid: string): string {
	return OID_NAMES[oid] || oid;
}

export function parseName(
	rdnSequence: pkijs.RelativeDistinguishedNames
): ParsedName {
	const result: ParsedName = { raw: '' };
	const rawParts: string[] = [];

	for (const rdn of rdnSequence.typesAndValues) {
		const oid = rdn.type;
		const value =
			rdn.value.valueBlock?.value?.toString?.() ||
			rdn.value.valueBlock?.toString?.() ||
			'';

		switch (oid) {
			case '2.5.4.3':
				result.commonName = value;
				rawParts.push(`CN=${value}`);
				break;
			case '2.5.4.6':
				result.country = result.country || [];
				result.country.push(value);
				rawParts.push(`C=${value}`);
				break;
			case '2.5.4.7':
				result.locality = result.locality || [];
				result.locality.push(value);
				rawParts.push(`L=${value}`);
				break;
			case '2.5.4.8':
				result.state = result.state || [];
				result.state.push(value);
				rawParts.push(`ST=${value}`);
				break;
			case '2.5.4.10':
				result.organization = result.organization || [];
				result.organization.push(value);
				rawParts.push(`O=${value}`);
				break;
			case '2.5.4.11':
				result.organizationalUnit = result.organizationalUnit || [];
				result.organizationalUnit.push(value);
				rawParts.push(`OU=${value}`);
				break;
			case '2.5.4.5':
				result.serialNumber = value;
				rawParts.push(`SERIALNUMBER=${value}`);
				break;
			case '1.2.840.113549.1.9.1':
				result.emailAddress = value;
				rawParts.push(`EMAIL=${value}`);
				break;
			default:
				rawParts.push(`${getOidName(oid)}=${value}`);
		}
	}

	result.raw = rawParts.join(', ');
	return result;
}

function parseKeyUsage(extension: pkijs.Extension): string[] {
	const usages: string[] = [];
	try {
		const asn = asn1js.fromBER(extension.extnValue.valueBlock.valueHexView);
		if (asn.result instanceof asn1js.BitString) {
			const bits = asn.result.valueBlock.valueHexView;
			for (let i = 0; i < KEY_USAGE_FLAGS.length; i++) {
				const byteIndex = Math.floor(i / 8);
				const bitIndex = 7 - (i % 8);
				if (byteIndex < bits.length && (bits[byteIndex] >> bitIndex) & 1) {
					usages.push(KEY_USAGE_FLAGS[i]);
				}
			}
		}
	} catch {
		// Ignore parse errors
	}
	return usages;
}

function parseExtendedKeyUsage(extension: pkijs.Extension): string[] {
	const usages: string[] = [];
	try {
		const extKeyUsage = new pkijs.ExtKeyUsage({
			schema: asn1js.fromBER(extension.extnValue.valueBlock.valueHexView).result
		});
		for (const keyPurpose of extKeyUsage.keyPurposes) {
			usages.push(getOidName(keyPurpose));
		}
	} catch {
		// Ignore parse errors
	}
	return usages;
}

function parseBasicConstraints(extension: pkijs.Extension): {
	isCA: boolean;
	pathLength?: number;
} {
	try {
		const basicConstraints = new pkijs.BasicConstraints({
			schema: asn1js.fromBER(extension.extnValue.valueBlock.valueHexView).result
		});
		return {
			isCA: basicConstraints.cA,
			pathLength:
				typeof basicConstraints.pathLenConstraint === 'number'
					? basicConstraints.pathLenConstraint
					: undefined
		};
	} catch {
		return { isCA: false };
	}
}

function parseSAN(
	extension: pkijs.Extension
): { type: string; value: string }[] {
	const names: { type: string; value: string }[] = [];
	try {
		const altNames = new pkijs.GeneralNames({
			schema: asn1js.fromBER(extension.extnValue.valueBlock.valueHexView).result
		});
		for (const name of altNames.names) {
			let type: string;
			let value: string;

			switch (name.type) {
				case 0:
					type = 'Other Name';
					value = 'OID: ' + (name.value as { type_id: string })?.type_id;
					break;
				case 1:
					type = 'Email';
					value = name.value as string;
					break;
				case 2:
					type = 'DNS';
					value = name.value as string;
					break;
				case 3:
					type = 'X.400 Address';
					value = '[X.400]';
					break;
				case 4:
					type = 'Directory Name';
					value =
						name.value instanceof pkijs.RelativeDistinguishedNames
							? parseName(name.value).raw
							: '[DN]';
					break;
				case 5:
					type = 'EDI Party Name';
					value = '[EDI]';
					break;
				case 6:
					type = 'URI';
					value = name.value as string;
					break;
				case 7: {
					type = 'IP Address';
					const ip = new Uint8Array(
						(name.value as asn1js.OctetString).valueBlock.valueHexView
					);
					value =
						ip.length === 4 // If already octet split, just join
							? ip.join('.')
							: Array.from({ length: 8 }, (_, i) =>
									((ip[2 * i] << 8) | ip[2 * i + 1]).toString(16)
								).join(':'); // this is a little confusing, but so is ipv6
					// 1st byte = high 1/2, shift left 8 bits <<
					// OR 2nd byte into low 8 bits (other half)
					// join to string
					break;
				}
				case 8:
					type = 'Registered ID';
					value = name.value as string;
					break;
				default:
					type = 'Unknown';
					value = '[Unknown]';
			}

			names.push({ type, value });
		}
	} catch {
		// Ignore parse errors
	}
	return names;
}

function parseSubjectKeyIdentifier(extension: pkijs.Extension): string {
	try {
		const asn = asn1js.fromBER(extension.extnValue.valueBlock.valueHexView);
		if (asn.result instanceof asn1js.OctetString) {
			return formatHex(new Uint8Array(asn.result.valueBlock.valueHexView));
		}
	} catch {
		// Ignore parse errors
	}
	return '';
}

function parseAuthorityKeyIdentifier(extension: pkijs.Extension): {
	keyIdentifier?: string;
	authorityCertIssuer?: string;
	authorityCertSerialNumber?: string;
} {
	try {
		const aki = new pkijs.AuthorityKeyIdentifier({
			schema: asn1js.fromBER(extension.extnValue.valueBlock.valueHexView).result
		});
		return {
			keyIdentifier: aki.keyIdentifier
				? formatHex(new Uint8Array(aki.keyIdentifier.valueBlock.valueHexView))
				: undefined,
			authorityCertSerialNumber: aki.authorityCertSerialNumber
				? formatHex(
						new Uint8Array(
							aki.authorityCertSerialNumber.valueBlock.valueHexView
						)
					)
				: undefined
		};
	} catch {
		return {};
	}
}

function parseCRLDistributionPoints(extension: pkijs.Extension): string[] {
	const points: string[] = [];
	try {
		const crlDP = new pkijs.CRLDistributionPoints({
			schema: asn1js.fromBER(extension.extnValue.valueBlock.valueHexView).result
		});
		for (const dp of crlDP.distributionPoints) {
			if (dp.distributionPoint) {
				// distributionPoint can be an array of GeneralName or a GeneralNames object
				const dpValue = dp.distributionPoint as unknown;
				if (Array.isArray(dpValue)) {
					for (const name of dpValue as pkijs.GeneralName[]) {
						if (name.type === 6) {
							points.push(name.value as string);
						}
					}
				} else if (
					dpValue &&
					typeof dpValue === 'object' &&
					'names' in dpValue
				) {
					const dpNames = dpValue as { names: pkijs.GeneralName[] };
					for (const name of dpNames.names) {
						if (name.type === 6) {
							points.push(name.value as string);
						}
					}
				}
			}
		}
	} catch {
		// Ignore parse errors
	}
	return points;
}

function parseAuthorityInfoAccess(
	extension: pkijs.Extension
): { method: string; location: string }[] {
	const accessInfo: { method: string; location: string }[] = [];
	try {
		const aia = new pkijs.InfoAccess({
			schema: asn1js.fromBER(extension.extnValue.valueBlock.valueHexView).result
		});
		for (const accessDescription of aia.accessDescriptions) {
			let method: string;
			switch (accessDescription.accessMethod) {
				case '1.3.6.1.5.5.7.48.1':
					method = 'OCSP';
					break;
				case '1.3.6.1.5.5.7.48.2':
					method = 'CA Issuers';
					break;
				default:
					method = getOidName(accessDescription.accessMethod);
			}
			const location =
				accessDescription.accessLocation.type === 6
					? (accessDescription.accessLocation.value as string)
					: '[Non-URI]';
			accessInfo.push({ method, location });
		}
	} catch {
		// Ignore parse errors
	}
	return accessInfo;
}

export function parseExtension(extension: pkijs.Extension): ParsedExtension {
	const oid = extension.extnID;
	const name = getOidName(oid);
	const critical = extension.critical;
	let value: unknown;

	switch (oid) {
		case '2.5.29.15':
			value = parseKeyUsage(extension);
			break;
		case '2.5.29.37':
			value = parseExtendedKeyUsage(extension);
			break;
		case '2.5.29.19':
			value = parseBasicConstraints(extension);
			break;
		case '2.5.29.17':
			value = parseSAN(extension);
			break;
		case '2.5.29.14':
			value = parseSubjectKeyIdentifier(extension);
			break;
		case '2.5.29.35':
			value = parseAuthorityKeyIdentifier(extension);
			break;
		case '2.5.29.31':
			value = parseCRLDistributionPoints(extension);
			break;
		case '1.3.6.1.5.5.7.1.1':
			value = parseAuthorityInfoAccess(extension);
			break;
		default:
			value = formatHex(
				new Uint8Array(extension.extnValue.valueBlock.valueHexView)
			);
	}

	return { oid, name, critical, value };
}

export function formatHex(bytes: Uint8Array): string {
	return Array.from(bytes)
		.map((b) => b.toString(16).padStart(2, '0').toUpperCase())
		.join(':');
}

export async function computeThumbprint(
	der: Uint8Array,
	algorithm: 'SHA-1' | 'SHA-256'
): Promise<string> {
	// Create a new ArrayBuffer copy to ensure compatibility with crypto.subtle.digest
	const buffer = new ArrayBuffer(der.length);
	new Uint8Array(buffer).set(der);
	const hashBuffer = await crypto.subtle.digest(algorithm, buffer);
	return formatHex(new Uint8Array(hashBuffer));
}

export function getPublicKeyInfo(
	subjectPublicKeyInfo: pkijs.PublicKeyInfo
): ParsedPublicKey {
	const algorithmOid = subjectPublicKeyInfo.algorithm.algorithmId;
	let algorithm = getOidName(algorithmOid);
	let keySize: number | undefined;
	let curve: string | undefined;

	try {
		const pkInfo = subjectPublicKeyInfo;

		// RSA key
		if (
			algorithmOid === '1.2.840.113549.1.1.1' ||
			algorithmOid.startsWith('1.2.840.113549.1.1.')
		) {
			const rsaPublicKey = new pkijs.RSAPublicKey({
				schema: asn1js.fromBER(pkInfo.subjectPublicKey.valueBlock.valueHexView)
					.result
			});
			keySize = rsaPublicKey.modulus.valueBlock.valueHexView.byteLength * 8;
			// Adjust for leading zeros
			const modBytes = new Uint8Array(
				rsaPublicKey.modulus.valueBlock.valueHexView
			);
			if (modBytes[0] === 0) {
				keySize -= 8;
			}
		}

		// EC key
		if (algorithmOid === '1.2.840.10045.2.1') {
			const params = pkInfo.algorithm.algorithmParams;
			if (params instanceof asn1js.ObjectIdentifier) {
				curve = getOidName(params.valueBlock.toString());
				// Determine key size from curve
				switch (params.valueBlock.toString()) {
					case '1.2.840.10045.3.1.7':
						keySize = 256;
						break;
					case '1.3.132.0.34':
						keySize = 384;
						break;
					case '1.3.132.0.35':
						keySize = 521;
						break;
				}
			}
			algorithm = 'EC';
		}

		// Ed25519/Ed448
		if (algorithmOid === '1.3.101.112') {
			keySize = 256;
		} else if (algorithmOid === '1.3.101.113') {
			keySize = 456;
		}
	} catch {
		// Ignore parse errors
	}

	return {
		algorithm,
		keySize,
		curve,
		rawAlgorithmOid: algorithmOid
	};
}

export async function parseCertificateDer(
	der: Uint8Array
): Promise<ParsedCertificate> {
	// Create a new ArrayBuffer copy to ensure type compatibility
	const buffer = new ArrayBuffer(der.length);
	new Uint8Array(buffer).set(der);
	const asn1 = asn1js.fromBER(buffer);
	if (asn1.offset === -1) {
		throw new Error('Failed to parse DER data');
	}

	const cert = new pkijs.Certificate({ schema: asn1.result });

	const version = cert.version + 1; // X.509 version is 0-indexed
	const serialNumber = formatHex(
		new Uint8Array(cert.serialNumber.valueBlock.valueHexView)
	);

	const subject = parseName(cert.subject);
	const issuer = parseName(cert.issuer);

	const notBefore = cert.notBefore.value;
	const notAfter = cert.notAfter.value;
	const now = new Date();
	const daysRemaining = Math.ceil(
		(notAfter.getTime() - now.getTime()) / (1000 * 60 * 60 * 24)
	);

	const validity: ParsedValidity = {
		notBefore,
		notAfter,
		isExpired: now > notAfter,
		isNotYetValid: now < notBefore,
		daysRemaining
	};

	const publicKey = getPublicKeyInfo(cert.subjectPublicKeyInfo);

	const signatureAlgorithmOid = cert.signatureAlgorithm.algorithmId;
	const signature: ParsedSignature = {
		algorithm: getOidName(signatureAlgorithmOid),
		rawAlgorithmOid: signatureAlgorithmOid
	};

	const extensions: ParsedExtension[] = [];
	let isCA = false;

	if (cert.extensions) {
		for (const ext of cert.extensions) {
			const parsed = parseExtension(ext);
			extensions.push(parsed);

			if (
				ext.extnID === '2.5.29.19' &&
				parsed.value &&
				typeof parsed.value === 'object' &&
				'isCA' in parsed.value
			) {
				isCA = (parsed.value as { isCA: boolean }).isCA;
			}
		}
	}

	const isSelfSigned = subject.raw === issuer.raw;

	// Only compute SHA256 thumbprint if SKI is not present
	const hasSKI = extensions.some((ext) => ext.oid === '2.5.29.14');

	const thumbprints = hasSKI
		? undefined
		: { sha256: await computeThumbprint(der, 'SHA-256') };

	return {
		version,
		serialNumber,
		subject,
		issuer,
		validity,
		publicKey,
		signature,
		extensions,
		isSelfSigned,
		isCA,
		thumbprints
	};
}
