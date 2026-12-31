import * as z from 'zod/v4';

import {
	sanAttributeSchema,
	subjectDnAttributeSchema
} from '#lib/types/schemas/subjectAttributeSchemas';

export const rootIssuerUriTemplateAliases = [
	'IssuerCN',
	'IssuerDN',
	'Serial',
	'CertificateAuthorityName'
];

export const rootOcspUriTemplateAliases = [
	'CertificateAuthorityId',
	'CertificateAuthorityName',
	'CertificateAuthorityKey',
	'IssuerCN',
	'IssuerDN',
	'Serial',
	'PartitionId'
];

export function validateRootAiaUris(
	value: unknown,
	aliases: readonly string[]
): string | undefined {
	if (!Array.isArray(value)) return;
	if (new Set(value).size !== value.length) return 'Enter each URL only once.';
	for (const uri of value) {
		if (typeof uri !== 'string') return 'Enter an absolute URL.';
		// shortcut: Validate the syntax offered by the editor, use the Go renderer if the editor exposes more template syntax.
		const rendered = uri.replace(
			/\{\{\s*(?:(or)\s+)?\$?\.([A-Za-z]\w*)(\s+"(?:[^"\\]|\\.)*")?\s*\}\}/g,
			(template, or: string | undefined, alias: string, fallback?: string) =>
				aliases.includes(alias) && (or || !fallback) ? 'example' : template
		);
		if (/\{\{[^{}]*\b(?:CertificateId|VSpath)\b/.test(rendered)) {
			return 'Use a URL without CertificateId or VSpath on a self-signed root.';
		}
		if (/\{\{|\}\}/.test(rendered)) {
			return 'Use a URL with supported template variables.';
		}
		if (
			rendered !== rendered.trim() ||
			/[\t\n\r\\]/.test(rendered) ||
			/%(?![a-f\d]{2})/i.test(rendered) ||
			!/^[a-z][a-z\d+.-]*:/i.test(rendered) ||
			(/^(?:https?|ldaps?):/i.test(rendered) &&
				!/^[a-z]+:\/\/[^/?#]/i.test(rendered)) ||
			!URL.canParse(rendered)
		) {
			return 'Enter an absolute URL.';
		}
	}
}

export const authorityConfigZodSchema = z
	.object({
		subjectDnAttributes: z.array(subjectDnAttributeSchema).default([]),
		subjectAlternativeNameAttributes: z.array(sanAttributeSchema).default([]),
		permittedDnsDomains: z.array(z.string()).default([]),
		permittedIpRanges: z.array(z.string()).default([]),
		permittedEmailAddresses: z.array(z.string()).default([]),
		permittedUriDomains: z.array(z.string()).default([]),
		excludedDnsDomains: z.array(z.string()).default([]),
		excludedIpRanges: z.array(z.string()).default([]),
		excludedEmailAddresses: z.array(z.string()).default([]),
		excludedUriDomains: z.array(z.string()).default([]),
		customCertificateExtIds: z.array(z.string().uuid()).default([]),
		signatureAlgorithm: z.string().min(1, 'A signature algorithm is required'),
		alternativeSignatureAlgorithm: z.string().optional(),
		crlValidityPeriod: z.string().optional(),
		deltaCrlValidityPeriod: z.string().optional(),
		crlOverlapPeriod: z.string().optional(),
		crlPartitionMode: z.string().optional(),
		numCrlPartitions: z.number().int().min(0).optional(),
		crlIncludeExpired: z.boolean().optional(),
		crlDistributionPointUris: z.array(z.string()).default([]),
		deltaCrlDistributionPointUris: z.array(z.string()).default([]),
		ocspUris: z.array(z.string()).default([]),
		issuerUris: z.array(z.string()).default([])
	})
	.passthrough();

export const certificateProfileConfigZodSchema = z
	.object({
		maxPathLength: z.number().int().nonnegative().nullish(),
		maxPathLengthZero: z.boolean().optional(),
		availableKeyTypes: z.array(z.string()).default([]),
		availableAlternativeKeyTypes: z.array(z.string()).default([]),
		signatureAlgorithm: z.string().optional(),
		alternativeSignatureAlgorithm: z.string().optional(),
		allowCsrSubjectDnOverride: z.boolean().optional(),
		allowCsrKeyUsageOverride: z.boolean().optional(),
		allowCsrExtensionOverride: z.boolean().optional(),
		oidListIsAllowlist: z.boolean().optional(),
		oidList: z
			.array(
				z
					.string()
					.regex(/^([0-2])((\.0)|(\.[1-9][0-9]*))*$/, 'Invalid OID format')
			)
			.default([]),
		basicConstraintsValid: z.boolean().optional(),
		includeAuthorityKeyIdentifier: z.boolean().optional(),
		akiHashAlgorithm: z.string().optional(),
		includeSubjectKeyIdentifier: z.boolean().optional(),
		skiHashAlgorithm: z.string().optional(),
		useKeyUsage: z.boolean().optional(),
		keyUsageCritical: z.boolean().optional(),
		removeEncryptionUsageOnEccKeys: z.boolean().optional(),
		keyUsages: z.array(z.string()).default([]),
		useExtendedKeyUsage: z.boolean().optional(),
		extendedKeyUsageCritical: z.boolean().optional(),
		extendedKeyUsages: z.array(z.string()).default([]),
		useSubjectAlternativeName: z.boolean().optional(),
		subjectAlternativeNameCritical: z.boolean().optional(),
		useIssuerAlternativeName: z.boolean().optional(),
		issuerAlternativeNameCritical: z.boolean().optional(),
		useNameConstraints: z.boolean().optional(),
		nameConstraintsCritical: z.boolean().optional(),
		useCrlDistributionPoints: z.boolean().optional(),
		crlDistributionPointsCritical: z.boolean().optional(),
		useCaDefinedCdp: z.boolean().optional(),
		crlDistributionPointUris: z.array(z.string()).default([]),
		useDeltaCrlDistributionPoints: z.boolean().optional(),
		useCaDefinedDeltaCdp: z.boolean().optional(),
		deltaCrlDistributionPointUris: z.array(z.string()).default([]),
		useAuthorityInformationAccess: z.boolean().optional(),
		useCaDefinedOcspUri: z.boolean().optional(),
		ocspUris: z.array(z.string()).default([]),
		useCaDefinedIssuerUri: z.boolean().optional(),
		issuerUris: z.array(z.string()).default([]),
		ocspNoCheck: z.boolean().optional(),
		cnPrefix: z.string().optional(),
		cnSuffix: z.string().optional(),
		customExtKeyUsageIds: z.array(z.string().uuid()).default([]),
		customCertificateExtIds: z.array(z.string().uuid()).default([])
	})
	.passthrough();

export const endEntityProfileConfigZodSchema = z
	.object({
		subjectDnAttributes: z.array(subjectDnAttributeSchema).default([]),
		subjectAlternativeNameAttributes: z.array(sanAttributeSchema).default([]),
		useNameConstraintsPermitted: z.boolean().optional(),
		nameConstraintsPermittedRequired: z.boolean().optional(),
		useNameConstraintsExcluded: z.boolean().optional(),
		nameConstraintsExcludedRequired: z.boolean().optional(),
		useCustomCertificateExts: z.boolean().optional()
	})
	.passthrough();

export const endEntityConfigZodSchema = z.object({
	subjectDnAttributes: z.array(subjectDnAttributeSchema).default([]),
	subjectAlternativeNameAttributes: z.array(sanAttributeSchema).default([]),
	permittedDnsDomains: z.array(z.string()).default([]),
	permittedIpRanges: z.array(z.string()).default([]),
	permittedEmailAddresses: z.array(z.string()).default([]),
	permittedUriDomains: z.array(z.string()).default([]),
	excludedDnsDomains: z.array(z.string()).default([]),
	excludedIpRanges: z.array(z.string()).default([]),
	excludedEmailAddresses: z.array(z.string()).default([]),
	excludedUriDomains: z.array(z.string()).default([]),
	customCertificateExtIds: z.array(z.string().uuid()).default([])
});
