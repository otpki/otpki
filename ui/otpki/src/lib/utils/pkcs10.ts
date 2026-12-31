/**
 * PKCS#10 Certificate Signing Request utilities
 * Handles normalization between PEM and DER formats and validation using pkijs
 */

import * as asn1js from 'asn1js';
import * as pkijs from 'pkijs';

import { pemToDer } from './formatters';

export interface PKCS10ValidationResult {
	isValid: boolean;
	error?: string;
	format: 'PEM' | 'DER' | 'UNKNOWN';
	derBytes?: Uint8Array;
}

/**
 * Normalizes PKCS#10 CSR data to DER format and validates it using pkijs
 * @param input - PEM string, base64-encoded DER string, DER bytes, or File object containing PKCS#10 CSR
 * @returns Validation result with DER bytes if successful
 */
export async function normalizePKCS10(
	input: string | Uint8Array | File
): Promise<PKCS10ValidationResult> {
	try {
		let derBytes: Uint8Array;
		let sourceFormat: 'PEM' | 'DER' | 'UNKNOWN';

		// Normalize File input to bytes — contents may be PEM text, base64 DER,
		// or raw DER, so run them through the same detection below.
		if (input instanceof File) {
			input = new Uint8Array(await input.arrayBuffer());
		}

		if (typeof input === 'string') {
			// Handle string input - detect PEM vs base64 DER
			if (isPEMFormat(input)) {
				derBytes = pemToDer(new TextEncoder().encode(input));
				sourceFormat = 'PEM';
			} else if (isBase64DER(input)) {
				// Handle base64-encoded DER
				derBytes = base64ToDER(input);
				sourceFormat = 'DER';
			} else {
				return {
					isValid: false,
					error: 'Invalid PKCS#10 format. Expected PEM or base64-encoded DER.',
					format: 'UNKNOWN'
				};
			}
		} else {
			// Handle Uint8Array - check if it contains PEM text or base64 DER
			const textContent = new TextDecoder().decode(input);
			if (isPEMFormat(textContent)) {
				derBytes = pemToDer(input);
				sourceFormat = 'PEM';
			} else if (isBase64DER(textContent)) {
				// Handle base64-encoded DER in Uint8Array
				derBytes = base64ToDER(textContent);
				sourceFormat = 'DER';
			} else {
				// Assume raw DER bytes
				derBytes = input;
				sourceFormat = 'DER';
			}
		}

		// Validate using pkijs
		const isValid = await validatePKCS10WithPKIJS(derBytes);
		if (!isValid) {
			return {
				isValid: false,
				error: 'Invalid PKCS#10 CSR structure',
				format: sourceFormat
			};
		}

		return {
			isValid: true,
			format: sourceFormat,
			derBytes
		};
	} catch (error) {
		return {
			isValid: false,
			error: `Failed to process PKCS#10: ${error instanceof Error ? error.message : 'Unknown error'}`,
			format: 'UNKNOWN'
		};
	}
}

/**
 * Validates PKCS#10 CSR structure using pkijs
 */
async function validatePKCS10WithPKIJS(derBytes: Uint8Array): Promise<boolean> {
	try {
		// Create ArrayBuffer from Uint8Array for pkijs compatibility
		const buffer = new ArrayBuffer(derBytes.length);
		new Uint8Array(buffer).set(derBytes);

		// Parse using asn1js
		const asn1 = asn1js.fromBER(buffer);
		if (asn1.offset === -1) {
			return false;
		}

		// Create and validate PKCS#10 CSR using pkijs
		const csr = new pkijs.CertificationRequest({ schema: asn1.result });

		// Basic validation - check if we can access key properties
		return !!(
			csr.version !== undefined &&
			csr.subject &&
			csr.subjectPublicKeyInfo
		);
	} catch {
		return false;
	}
}

/**
 * Detects if input is PEM format for PKCS#10 CSR
 */
function isPEMFormat(input: string): boolean {
	const pemPattern =
		/-----BEGIN\s+CERTIFICATE\s+REQUEST-----[\s\S]*-----END\s+CERTIFICATE\s+REQUEST-----/;
	return pemPattern.test(input.trim());
}

/**
 * Detects if input is base64-encoded DER data
 */
function isBase64DER(input: string): boolean {
	// Remove whitespace and check if it's valid base64
	const cleanInput = input.trim().replace(/\s/g, '');

	// Check if it's valid base64 and reasonable length for PKCS#10
	try {
		const decoded = atob(cleanInput);
		// Check if decoded data starts with ASN.1 SEQUENCE tag (0x30)
		return decoded.length > 10 && decoded.charCodeAt(0) === 0x30;
	} catch {
		return false;
	}
}

/**
 * Converts base64 string to DER bytes
 */
function base64ToDER(base64: string): Uint8Array {
	// Remove any whitespace
	const cleanBase64 = base64.replace(/\s/g, '');
	const binaryString = atob(cleanBase64);
	const bytes = new Uint8Array(binaryString.length);
	for (let i = 0; i < binaryString.length; i++) {
		bytes[i] = binaryString.charCodeAt(i);
	}
	return bytes;
}

/**
 * Field transform function for form data
 * Converts a PKCS#10 input (PEM string, base64 DER, raw DER bytes, or File)
 * to normalized DER bytes
 */
export async function pkcs10FieldTransform(
	value: string | Uint8Array | File | undefined
): Promise<Uint8Array | undefined> {
	if (!value) return undefined;

	const result = await normalizePKCS10(value);

	if (!result.isValid) {
		throw new Error(
			result.error || 'Invalid PKCS#10 certificate signing request'
		);
	}

	return result.derBytes;
}
