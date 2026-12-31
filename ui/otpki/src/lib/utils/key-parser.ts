import * as asn1js from 'asn1js';
import * as pkijs from 'pkijs';

import {
	computeThumbprint,
	getPublicKeyInfo,
	type ParsedPublicKey
} from './certificate-parser';
import { pemToDer } from './formatters';

export type { ParsedPublicKey };

export interface ParsedKey {
	publicKey: ParsedPublicKey;
	thumbprints: {
		sha1: string;
		sha256: string;
	};
}

export async function parsePublicKeyDer(der: Uint8Array): Promise<ParsedKey> {
	const buffer = new ArrayBuffer(der.length);
	new Uint8Array(buffer).set(der);
	const asn1 = asn1js.fromBER(buffer);
	if (asn1.offset === -1) {
		throw new Error('Failed to parse DER data');
	}

	const publicKeyInfo = new pkijs.PublicKeyInfo({ schema: asn1.result });
	const publicKey = getPublicKeyInfo(publicKeyInfo);

	const [sha1Thumbprint, sha256Thumbprint] = await Promise.all([
		computeThumbprint(der, 'SHA-1'),
		computeThumbprint(der, 'SHA-256')
	]);

	return {
		publicKey,
		thumbprints: {
			sha1: sha1Thumbprint,
			sha256: sha256Thumbprint
		}
	};
}

export function parsePublicKeyPem(pem: string): Promise<ParsedKey> {
	return parsePublicKeyDer(pemToDer(new TextEncoder().encode(pem)));
}
