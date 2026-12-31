import type { PluginRegistry } from '#lib/plugins/registry';
import type { FieldConditionFn } from '#lib/types/components/form.svelte';
import { isPositiveDuration } from '#lib/utils/duration';
import { conditions, RESET_TO_DEFAULT } from '#lib/utils/form-conditions';
import { keyAlgorithmConditions } from '#lib/utils/key-algorithms';
import { hasSignificantValue } from '#lib/utils/protobuf-forms';
import { CustomCertificateExtensionSchema } from '#proto/otpki/common/core/certificate_extension/v1/certificate_extension_pb';
import { CustomExtKeyUsageSchema } from '#proto/otpki/common/core/extended_key_usage/v1/extended_key_usage_pb';
import { GetCustomCertificateExtensionListRequestSchema } from '#proto/otpki/public/issuance/certificate_extension/v1/certificate_extension_pb';
import { getCustomCertificateExtensionList } from '#proto/otpki/public/issuance/certificate_extension/v1/certificate_extension-CertificateExtensionService_connectquery';
import { GetCustomExtKeyUsageListRequestSchema } from '#proto/otpki/public/issuance/extended_key_usage/v1/extended_key_usage_pb';
import { getCustomExtKeyUsageList } from '#proto/otpki/public/issuance/extended_key_usage/v1/extended_key_usage-ExtendedKeyUsageService_connectquery';
import { resolve } from '$app/paths';

import {
	AuthorityConfigSchema,
	CertificateProfileConfigSchema,
	EndEntityConfigSchema,
	EndEntityProfileConfigSchema
} from './gen/otpki/public/plugin/certificate_authority/x509/v1/x509_pb';
import {
	authorityConfigZodSchema,
	certificateProfileConfigZodSchema,
	endEntityConfigZodSchema,
	endEntityProfileConfigZodSchema,
	rootIssuerUriTemplateAliases,
	rootOcspUriTemplateAliases,
	validateRootAiaUris
} from './schemas';

const csrExtensionPolicyVisible = conditions.anyVisible(
	conditions.showWhen('providerConfig.allowCsrExtensionOverride', true),
	conditions.showWhen('providerConfig.allowCsrKeyUsageOverride', true)
);

const uriTemplateAliases = [...rootOcspUriTemplateAliases, 'VSpath'];

const issuerUriTemplateAliases = [
	...rootIssuerUriTemplateAliases,
	'VSpath',
	'CertificateId'
];

const rootAiaUriCondition = (aliases: string[]) =>
	conditions.when(
		'purpose',
		'ROOT_CA',
		conditions.set({
			props: { aliases },
			validate: (value) => validateRootAiaUris(value, aliases)
		})
	);

function getValueByPath(obj: Record<string, unknown>, path: string): unknown {
	const segments = path.split(/\.|\[|\]/).filter(Boolean);
	let current: unknown = obj;
	for (const segment of segments) {
		if (current == null) return undefined;
		if (Array.isArray(current) && /^\d+$/.test(segment)) {
			current = current[Number(segment)];
		} else {
			current = (current as Record<string, unknown>)[segment];
		}
	}
	return current;
}

// Form-only field (no proto counterpart): CRL generation is enabled exactly
// when a CRL validity period is configured — the existing backend contract.
const CRL_GENERATION_FIELD = 'providerConfig.crlGeneration';
// Mirrors the implicit fallback createCRL applies when validity is unset.
const DEFAULT_CRL_VALIDITY_PERIOD = '604800s'; // 7 days

// Fields gated by the toggle. Some (e.g. CA-defined CDP URIs) also feed cert
// issuance, so an existing value in any of them seeds the toggle on — turning
// it off must be an explicit choice, never a silent strip on unrelated edits.
const CRL_GATED_FIELDS = [
	'providerConfig.crlValidityPeriod',
	'providerConfig.deltaCrlValidityPeriod',
	'providerConfig.crlOverlapPeriod',
	'providerConfig.crlPartitionMode',
	'providerConfig.numCrlPartitions',
	'providerConfig.crlIncludeExpired',
	'providerConfig.includeCrlIssuingDistributionPoint',
	'providerConfig.crlDistributionPointUris',
	'providerConfig.deltaCrlDistributionPointUris'
] as const;

function crlGenerationEnabled(data: Record<string, unknown>): boolean {
	return getValueByPath(data, CRL_GENERATION_FIELD) === true;
}

// Gate shared by every CRL-gated field. Only an explicit off strips values
// (the opt-out contract). While the toggle is unset the fields stay hidden
// but untouched — wiping on an unseeded toggle would destroy the loaded
// config that seedCrlGeneration itself reads to turn the toggle on.
const crlGate: FieldConditionFn = (data) => {
	const state = getValueByPath(data, CRL_GENERATION_FIELD);
	if (state === true) return { visible: true };
	if (state === false) return { visible: false, value: RESET_TO_DEFAULT };
	return { visible: false };
};
crlGate.deps = [CRL_GENERATION_FIELD];

// Seeds the toggle on when existing config implies CRLs are in play. Forced
// `value` write, not a `defaultValue`: the field lives in an advanced-gated
// group, so its FormField may never mount to commit a default. Guarded on
// `undefined` so the user's explicit switch position always wins — an
// explicit off strips the gated fields via crlGate and keeps seeding off.
const seedCrlGeneration: FieldConditionFn = (data, fieldValue) =>
	fieldValue === undefined &&
	CRL_GATED_FIELDS.some((path) =>
		hasSignificantValue(getValueByPath(data, path))
	)
		? { value: true }
		: {};
seedCrlGeneration.deps = [...CRL_GATED_FIELDS];

// Opted-in duration fields must hold a positive duration. Empty stays valid —
// required-ness is expressed via `required` — but any entered text, including
// "0s" (which parses as empty), must resolve to a positive duration.
const positiveDuration =
	(label: string) =>
	(value: unknown): string | undefined => {
		const text = typeof value === 'string' ? value.trim() : '';
		if (!text) return undefined;
		return isPositiveDuration(text)
			? undefined
			: `${label} must be a duration greater than zero`;
	};

function getAttributeType(data: Record<string, unknown>): string | undefined {
	const path = (data as Record<string, unknown>)._fieldPath as
		string | undefined;
	if (!path) return undefined;
	const itemPath = path.match(/^.+\[\d+\]/)?.[0];
	const item = itemPath
		? (getValueByPath(data, itemPath) as Record<string, unknown>)
		: data;
	return item?.attributeType as string | undefined;
}

export function register(registry: PluginRegistry): void {
	registry.certificateAuthorityProviders.register({
		id: 'x509',
		label: 'X.509',
		config: {
			exclude: ['initialCrlNumbers'],
			schemas: {
				formSchema: AuthorityConfigSchema,
				zodSchema: authorityConfigZodSchema
			},
			labelMap: {
				'providerConfig.subjectDnAttributes': 'Subject DN Attributes',
				'providerConfig.subjectAlternativeNameAttributes':
					'Subject Alternative Name Attributes',
				'providerConfig.permittedDnsDomains': 'Permitted DNS Domains',
				'providerConfig.permittedIpRanges': 'Permitted IP Ranges',
				'providerConfig.permittedEmailAddresses': 'Permitted Email Addresses',
				'providerConfig.permittedUriDomains': 'Permitted URI Domains',
				'providerConfig.excludedDnsDomains': 'Excluded DNS Domains',
				'providerConfig.excludedIpRanges': 'Excluded IP Ranges',
				'providerConfig.excludedEmailAddresses': 'Excluded Email Addresses',
				'providerConfig.excludedUriDomains': 'Excluded URI Domains',
				'providerConfig.customCertificateExtIds':
					'Custom Certificate Extensions',
				'providerConfig.signatureAlgorithm': 'Signature Algorithm',
				'providerConfig.alternativeSignatureAlgorithm':
					'Alternative Signature Algorithm',
				'providerConfig.crlValidityPeriod': 'CRL Validity Period',
				'providerConfig.deltaCrlValidityPeriod': 'Delta CRL Validity Period',
				'providerConfig.crlOverlapPeriod': 'CRL Overlap Period',
				'providerConfig.includeCrlIssuingDistributionPoint':
					'Include Issuing Distribution Point',
				'providerConfig.crlPartitionMode': 'CRL Partition Mode',
				'providerConfig.numCrlPartitions': 'Number of CRL Partitions',
				'providerConfig.crlIncludeExpired':
					'Include Expired Certificates in CRLs',
				'providerConfig.crlDistributionPointUris':
					'CRL Distribution Point URIs',
				'providerConfig.deltaCrlDistributionPointUris':
					'Delta CRL Distribution Point URIs',
				'providerConfig.ocspUris': 'OCSP URIs',
				'providerConfig.issuerUris': 'Issuer URIs'
			},
			fieldConfigs: {
				'providerConfig.subjectDnAttributes': {
					description:
						'Subject DN attributes set on the CA certificate (e.g. CN, O, C).'
				},
				'providerConfig.subjectAlternativeNameAttributes': {
					description: 'Subject alternative names set on the CA certificate.'
				},
				'providerConfig.permittedDnsDomains': {
					description:
						'DNS namespaces this CA may issue for. Empty means unconstrained.'
				},
				'providerConfig.permittedIpRanges': {
					description:
						'CIDR ranges this CA may issue for. Empty means unconstrained.'
				},
				'providerConfig.permittedEmailAddresses': {
					description:
						'Email domains or mailboxes this CA may issue for. Empty means unconstrained.'
				},
				'providerConfig.permittedUriDomains': {
					description:
						'URI domains this CA may issue for. Empty means unconstrained.'
				},
				'providerConfig.excludedDnsDomains': {
					description:
						'DNS namespaces this CA must not issue for, even when permitted.'
				},
				'providerConfig.excludedIpRanges': {
					description:
						'CIDR ranges this CA must not issue for, even when permitted.'
				},
				'providerConfig.excludedEmailAddresses': {
					description:
						'Email domains or mailboxes this CA must not issue for, even when permitted.'
				},
				'providerConfig.excludedUriDomains': {
					description:
						'URI domains this CA must not issue for, even when permitted.'
				},
				'providerConfig.signatureAlgorithm': {
					description:
						'Default signature algorithm for CA certificates. Must be compatible with the selected key.',
					required: true
				},
				'providerConfig.crlValidityPeriod': {
					description:
						'How long issued CRLs remain valid before a new one is required.',
					// Unset — not a zero duration — so reset-on-hide leaves the wire
					// field absent (backend: absent validity = CRL generation off).
					defaultValue: undefined
				},
				'providerConfig.deltaCrlValidityPeriod': {
					description: 'How long issued delta CRLs remain valid.',
					defaultValue: undefined
				},
				'providerConfig.crlOverlapPeriod': {
					description:
						'How far ahead of the current CRL’s expiration to schedule its replacement.',
					defaultValue: undefined
				},
				'providerConfig.numCrlPartitions': {
					description:
						'Number of CRL partitions when partition mode is enabled.'
				},
				'providerConfig.crlDistributionPointUris': {
					description:
						'URIs embedded in certificates for CRL distribution. May contain Go template fragments such as {{.CertificateAuthorityId}}.'
				},
				'providerConfig.deltaCrlDistributionPointUris': {
					description: 'URIs for delta CRL distribution points.'
				},
				'providerConfig.ocspUris': {
					description: 'OCSP responder URIs embedded in issued certificates.'
				},
				'providerConfig.issuerUris': {
					description:
						'Authority Information Access issuer URIs embedded in certificates.'
				},
				'providerConfig.customCertificateExtIds': {
					description:
						'Custom certificate extensions to request on the CA certificate.'
				},
				'providerConfig.alternativeSignatureAlgorithm': {
					description:
						'Signature algorithm used with the alternative key for hybrid certificates.'
				},
				'providerConfig.crlPartitionMode': {
					description:
						'How CRLs are partitioned: a fixed count, or MS-compatible naming.'
				},
				'providerConfig.crlIncludeExpired': {
					description: 'Include expired certificates in published CRLs.'
				}
			},
			fieldGroups: [
				{
					id: 'subjectNames',
					label: 'Subject & Alternative Names',
					description:
						'Subject DN and SAN attributes set on the CA certificate.',
					collapsible: true,
					fields: [
						'providerConfig.subjectDnAttributes',
						'providerConfig.subjectAlternativeNameAttributes'
					]
				},
				{
					id: 'nameConstraints',
					label: 'Name Constraints',
					description:
						'Namespaces this CA is permitted to — or excluded from — issuing certificates for.',
					collapsible: true,
					fields: [
						'providerConfig.permittedDnsDomains',
						'providerConfig.permittedIpRanges',
						'providerConfig.permittedEmailAddresses',
						'providerConfig.permittedUriDomains',
						'providerConfig.excludedDnsDomains',
						'providerConfig.excludedIpRanges',
						'providerConfig.excludedEmailAddresses',
						'providerConfig.excludedUriDomains'
					]
				},
				{
					id: 'signatureAlgorithms',
					label: 'Signature Algorithms',
					description: 'Algorithms this CA signs certificates and CRLs with.',
					collapsible: true,
					fields: [
						'providerConfig.signatureAlgorithm',
						'providerConfig.alternativeSignatureAlgorithm'
					]
				},
				{
					id: 'crlSettings',
					label: 'CRL Settings',
					description:
						'Revocation list validity periods, overlap, and partitioning.',
					collapsible: true,
					fields: [
						'providerConfig.crlGeneration',
						'providerConfig.crlValidityPeriod',
						'providerConfig.deltaCrlValidityPeriod',
						'providerConfig.crlOverlapPeriod',
						'providerConfig.crlPartitionMode',
						'providerConfig.numCrlPartitions',
						'providerConfig.crlIncludeExpired',
						'providerConfig.includeCrlIssuingDistributionPoint'
					]
				},
				{
					id: 'distributionUris',
					label: 'Distribution & Access URIs',
					description:
						'URIs embedded in issued certificates for CRLs, delta CRLs, OCSP, and issuer information.',
					collapsible: true,
					fields: [
						'providerConfig.crlDistributionPointUris',
						'providerConfig.deltaCrlDistributionPointUris',
						'providerConfig.ocspUris',
						'providerConfig.issuerUris'
					]
				}
			],
			extraFields: [
				// Opt-in control for CRL generation. Form-only — it never reaches
				// the wire; it maps to crlValidityPeriod being set (the backend's
				// contract for generating CRLs) via the conditionsMap below.
				{
					name: 'crlGeneration',
					type: 'switch',
					label: 'Generate CRLs',
					description:
						'Generate certificate revocation lists (CRLs) for this CA. The validity, partitioning, and distribution settings below only apply when enabled.'
				}
			],
			queryFields: {
				'providerConfig.customCertificateExtIds': {
					method: getCustomCertificateExtensionList,
					requestSchema: GetCustomCertificateExtensionListRequestSchema,
					listItemSchema: CustomCertificateExtensionSchema,
					valueField: 'id',
					labelField: 'name',
					displayFields: ['id', 'name', 'description'],
					searchFields: ['id', 'name'],
					pageSize: 10,
					createUrl: resolve('/extensions/ext/create'),
					itemName: 'Custom Certificate Extension'
				}
			},
			conditionsMap: {
				// Show the OID field for raw OID types and for HW module SANs (where
				// the OID is the hardware type OID). Provide context-appropriate labels
				// so users see "Hardware Module Type OID" vs "OtherName OID", etc.
				'*.oid': (data) => {
					const attrType = getAttributeType(data);
					const visible =
						attrType === 'SUBJECT_DN_ATTR_TYPE_OID' ||
						attrType === 'SAN_ATTR_TYPE_OID' ||
						attrType === 'SAN_ATTR_TYPE_HW_MODULE';
					if (!visible) {
						return { visible: false, value: RESET_TO_DEFAULT };
					}

					if (attrType === 'SAN_ATTR_TYPE_HW_MODULE') {
						return {
							visible: true,
							required: true,
							label: 'Hardware Module Type OID',
							description:
								'OID identifying the hardware module type (e.g. 1.3.6.1.4.1.52332.2).',
							placeholder: '1.3.6.1.4.1.52332.2'
						};
					}

					if (attrType === 'SAN_ATTR_TYPE_OID') {
						return {
							visible: true,
							required: true,
							label: 'OtherName OID',
							description: 'OID for the custom OtherName type.',
							placeholder: '1.2.3.4'
						};
					}

					return {
						visible: true,
						required: true,
						label: 'Custom DN OID',
						description: 'OID for the custom directory attribute.',
						placeholder: '1.2.3.4'
					};
				},

				// When editing a HW module SAN, the value is the hex serial and the
				// OID is the hardware type OID. The frontend joins them with ";" on
				// submit (see split/join helpers in schemas.ts).
				'*.attributeValue': (data) => {
					const attrType = getAttributeType(data);
					if (attrType === 'SAN_ATTR_TYPE_HW_MODULE') {
						return {
							label: 'Hardware Module Serial (Hex)',
							description: 'Hex serial value of the hardware module.',
							placeholder: '000D6FFFFE20C01C',
							required: true
						};
					}
					if (
						attrType === 'SAN_ATTR_TYPE_OID' ||
						attrType === 'SUBJECT_DN_ATTR_TYPE_OID'
					) {
						return {
							description: 'Value for the chosen OID.'
						};
					}
					return {};
				},

				'providerConfig.signatureAlgorithm':
					keyAlgorithmConditions.signatureAlgorithmForKeyRecord('keyId'),
				'providerConfig.alternativeSignatureAlgorithm':
					keyAlgorithmConditions.signatureAlgorithmForKeyRecord(
						'alternativeKeyId'
					),

				// CRL generation opt-in. Any configured CRL field implies the toggle
				// is on, so CAs created outside the form still render on.
				'providerConfig.crlGeneration': seedCrlGeneration,
				'providerConfig.crlValidityPeriod': conditions.all(
					crlGate,
					(data, fieldValue) =>
						crlGenerationEnabled(data)
							? {
									// Forced write, not a defaultValue — advanced-gated
									// fields may never mount to commit one, and the wire
									// value is what keeps CRL generation on. Only fills an
									// empty field; a configured value is left alone.
									value: hasSignificantValue(fieldValue)
										? undefined
										: DEFAULT_CRL_VALIDITY_PERIOD,
									required: true,
									validate: positiveDuration('CRL validity period')
								}
							: {}
				),
				'providerConfig.deltaCrlValidityPeriod': conditions.all(
					crlGate,
					(data) =>
						crlGenerationEnabled(data)
							? { validate: positiveDuration('Delta CRL validity period') }
							: {}
				),
				'providerConfig.includeCrlIssuingDistributionPoint': crlGate,
				'providerConfig.crlOverlapPeriod': conditions.all(crlGate, (data) =>
					crlGenerationEnabled(data)
						? { validate: positiveDuration('CRL overlap period') }
						: {}
				),
				'providerConfig.crlPartitionMode': crlGate,
				'providerConfig.numCrlPartitions': crlGate,
				'providerConfig.crlIncludeExpired': crlGate,
				'providerConfig.crlDistributionPointUris': crlGate,
				'providerConfig.deltaCrlDistributionPointUris': crlGate
			},
			templateFields: {
				'providerConfig.crlDistributionPointUris': uriTemplateAliases,
				'providerConfig.deltaCrlDistributionPointUris': uriTemplateAliases,
				'providerConfig.ocspUris': uriTemplateAliases,
				'providerConfig.issuerUris': issuerUriTemplateAliases
			}
		},
		certificateProfile: {
			schemas: {
				formSchema: CertificateProfileConfigSchema,
				zodSchema: certificateProfileConfigZodSchema
			},
			labelMap: {
				'providerConfig.maxPathLength': 'Maximum Path Length',
				'providerConfig.maxPathLengthZero': 'Maximum Path Length is Zero',
				'providerConfig.availableKeyTypes': 'Subject Key Types',
				'providerConfig.availableAlternativeKeyTypes':
					'Alternative Subject Key Types',
				'providerConfig.signatureAlgorithm': 'Issuer Signature Algorithm',
				'providerConfig.alternativeSignatureAlgorithm':
					'Alternative Issuer Signature Algorithm',
				'providerConfig.allowCsrSubjectDnOverride':
					'Allow CSR Subject DN Override',
				'providerConfig.allowCsrKeyUsageOverride':
					'Allow CSR Key Usage Override',
				'providerConfig.allowCsrExtensionOverride':
					'Allow CSR Extension Override',
				'providerConfig.oidListIsAllowlist': 'OID List Mode',
				'providerConfig.oidList': 'OID List',
				'providerConfig.basicConstraintsValid': 'Enable Basic Constraints',
				'providerConfig.includeAuthorityKeyIdentifier':
					'Include Authority Key Identifier (AKI)',
				'providerConfig.akiHashAlgorithm': 'AKI Hash Algorithm',
				'providerConfig.includeSubjectKeyIdentifier':
					'Include Subject Key Identifier (SKI)',
				'providerConfig.skiHashAlgorithm': 'SKI Hash Algorithm',
				'providerConfig.useKeyUsage': 'Enable Key Usage Extension',
				'providerConfig.keyUsageCritical': 'Mark Key Usage as Critical',
				'providerConfig.keyUsages': 'Key Usages',
				'providerConfig.removeEncryptionUsageOnEccKeys':
					'Remove Encryption Usage on ECC Keys',
				'providerConfig.useExtendedKeyUsage': 'Enable Extended Key Usage',
				'providerConfig.extendedKeyUsageCritical':
					'Mark Extended Key Usage as Critical',
				'providerConfig.extendedKeyUsages': 'Extended Key Usages',
				'providerConfig.useSubjectAlternativeName':
					'Enable Subject Alternative Name (SAN)',
				'providerConfig.subjectAlternativeNameCritical': 'Mark SAN as Critical',
				'providerConfig.useIssuerAlternativeName':
					'Enable Issuer Alternative Name (IAN)',
				'providerConfig.issuerAlternativeNameCritical': 'Mark IAN as Critical',
				'providerConfig.useNameConstraints': 'Enable Name Constraints',
				'providerConfig.nameConstraintsCritical':
					'Mark Name Constraints as Critical',
				'providerConfig.useCrlDistributionPoints':
					'Enable CRL Distribution Points (CDP)',
				'providerConfig.crlDistributionPointsCritical': 'Mark CDP as Critical',
				'providerConfig.useCaDefinedCdp': 'Use CA-Defined CDP',
				'providerConfig.crlDistributionPointUris':
					'CRL Distribution Point URIs',
				'providerConfig.useDeltaCrlDistributionPoints':
					'Enable Delta CRL Distribution Points',
				'providerConfig.useCaDefinedDeltaCdp': 'Use CA-Defined Delta CDP',
				'providerConfig.deltaCrlDistributionPointUris':
					'Delta CRL Distribution Point URIs',
				'providerConfig.useAuthorityInformationAccess':
					'Enable Authority Information Access (AIA)',
				'providerConfig.useCaDefinedOcspUri': 'Use CA-Defined OCSP URI',
				'providerConfig.ocspUris': 'OCSP URIs',
				'providerConfig.useCaDefinedIssuerUri': 'Use CA-Defined Issuer URI',
				'providerConfig.issuerUris': 'Issuer URIs',
				'providerConfig.ocspNoCheck': 'OCSP No Check',
				'providerConfig.cnPrefix': 'CN Prefix',
				'providerConfig.cnSuffix': 'CN Suffix',
				'providerConfig.customExtKeyUsageIds': 'Custom Extended Key Usages',
				'providerConfig.customCertificateExtIds':
					'Custom Certificate Extensions'
			},
			fieldConfigs: {
				'providerConfig.maxPathLength': {
					description:
						'Maximum number of subordinate CA certificates that may follow this certificate in a chain. Set to 0 to disable subordinate CA certificates below this CA. Leave blank for no limit.'
				},
				'providerConfig.signatureAlgorithm': {
					description:
						"Algorithm the issuing CA signs with. Compatibility depends on the issuing CA's key. Leave unspecified to use the issuing CA's configured algorithm, or the signing key's default when the CA leaves it unspecified."
				},
				'providerConfig.alternativeSignatureAlgorithm': {
					description:
						"Algorithm the issuing CA's alternative key signs with in hybrid certificates. An unspecified value uses the alternative key default."
				},
				'providerConfig.oidList': {
					description:
						'When extension override is allowed, these OIDs control which extensions may be overridden.'
				},
				'providerConfig.akiHashAlgorithm': {
					defaultValue: 'HASH_ALGORITHM_SHA256',
					description:
						"Hash used when computing the AKI from the issuer's public key."
				},
				'providerConfig.skiHashAlgorithm': {
					defaultValue: 'HASH_ALGORITHM_SHA256',
					description:
						"Hash used when computing the SKI from the subject's public key."
				},
				'providerConfig.crlDistributionPointUris': {
					description:
						'URIs embedded in certificates for CRL distribution. May contain Go template fragments such as {{.CertificateAuthorityId}}.'
				},
				'providerConfig.deltaCrlDistributionPointUris': {
					description: 'URIs for delta CRL distribution points.'
				},
				'providerConfig.ocspUris': {
					description: 'OCSP responder URIs embedded in issued certificates.'
				},
				'providerConfig.issuerUris': {
					description:
						'Authority Information Access issuer URIs embedded in certificates.'
				},
				'providerConfig.maxPathLengthZero': {
					description:
						'Whether issued certificates have an explicit path length of zero — no subordinate CAs may follow.'
				},
				'providerConfig.availableAlternativeKeyTypes': {
					description:
						'Key types allowed for the alternative subject key in hybrid certificates.'
				},
				'providerConfig.allowCsrSubjectDnOverride': {
					description:
						'Allow requesters to supply subject DN values in the CSR that differ from the profile.'
				},
				'providerConfig.allowCsrKeyUsageOverride': {
					description: 'Allow requesters to supply key usages in the CSR.'
				},
				'providerConfig.allowCsrExtensionOverride': {
					description:
						'Allow requesters to supply additional certificate extensions in the CSR.'
				},
				'providerConfig.oidListIsAllowlist': {
					description:
						'Treat the OID list as an allowlist of extensions that may be overridden, or a denylist of ones that may not.'
				},
				'providerConfig.basicConstraintsValid': {
					description:
						'Include the Basic Constraints extension on issued certificates.'
				},
				'providerConfig.includeAuthorityKeyIdentifier': {
					description:
						"Include an Authority Key Identifier extension identifying the issuer's key."
				},
				'providerConfig.includeSubjectKeyIdentifier': {
					description:
						"Include a Subject Key Identifier extension derived from the certificate's public key."
				},
				'providerConfig.useKeyUsage': {
					description: 'Include the Key Usage extension on issued certificates.'
				},
				'providerConfig.keyUsageCritical': {
					description: 'Mark the Key Usage extension as critical.'
				},
				'providerConfig.keyUsages': {
					description: 'Key usage bits asserted on issued certificates.'
				},
				'providerConfig.removeEncryptionUsageOnEccKeys': {
					description:
						'Strip encryption key usages that do not apply to ECC keys.'
				},
				'providerConfig.useExtendedKeyUsage': {
					description:
						'Include the Extended Key Usage extension on issued certificates.'
				},
				'providerConfig.extendedKeyUsageCritical': {
					description: 'Mark the Extended Key Usage extension as critical.'
				},
				'providerConfig.extendedKeyUsages': {
					description: 'Extended key usages asserted on issued certificates.'
				},
				'providerConfig.useSubjectAlternativeName': {
					description:
						'Include the Subject Alternative Name extension on issued certificates.'
				},
				'providerConfig.subjectAlternativeNameCritical': {
					description: 'Mark the SAN extension as critical.'
				},
				'providerConfig.useIssuerAlternativeName': {
					description:
						'Include the Issuer Alternative Name extension on issued certificates.'
				},
				'providerConfig.issuerAlternativeNameCritical': {
					description: 'Mark the IAN extension as critical.'
				},
				'providerConfig.useNameConstraints': {
					description:
						'Include the Name Constraints extension on issued CA certificates.'
				},
				'providerConfig.nameConstraintsCritical': {
					description: 'Mark the Name Constraints extension as critical.'
				},
				'providerConfig.useCrlDistributionPoints': {
					description: 'Include CRL Distribution Points on issued certificates.'
				},
				'providerConfig.crlDistributionPointsCritical': {
					description: 'Mark the CRL Distribution Points extension as critical.'
				},
				'providerConfig.useCaDefinedCdp': {
					description:
						"Use the issuing CA's configured CRL distribution point URIs instead of profile-specific ones."
				},
				'providerConfig.useDeltaCrlDistributionPoints': {
					description:
						'Include delta CRL distribution points on issued certificates.'
				},
				'providerConfig.useCaDefinedDeltaCdp': {
					description:
						"Use the issuing CA's configured delta CRL distribution point URIs."
				},
				'providerConfig.useAuthorityInformationAccess': {
					description:
						'Include the Authority Information Access extension (OCSP and issuer URIs) on issued certificates.'
				},
				'providerConfig.useCaDefinedOcspUri': {
					description: "Use the issuing CA's configured OCSP URIs."
				},
				'providerConfig.useCaDefinedIssuerUri': {
					description: "Use the issuing CA's configured issuer URIs."
				},
				'providerConfig.ocspNoCheck': {
					description:
						'Include the OCSP No Check extension (id-pkix-ocsp-nocheck) on issued certificates.'
				},
				'providerConfig.cnPrefix': {
					description:
						'Prefix prepended to the common name on issued certificates.'
				},
				'providerConfig.cnSuffix': {
					description:
						'Suffix appended to the common name on issued certificates.'
				},
				'providerConfig.customExtKeyUsageIds': {
					description:
						'Custom extended key usages to include on issued certificates.'
				},
				'providerConfig.customCertificateExtIds': {
					description:
						'Custom certificate extensions to include on issued certificates.'
				}
			},
			fieldGroups: [
				{
					id: 'subjectKeys',
					label: 'Subject Keys & Signature',
					description:
						'Key types end entities may use and the algorithms the issuer signs with.',
					collapsible: true,
					fields: [
						'providerConfig.availableKeyTypes',
						'providerConfig.availableAlternativeKeyTypes',
						'providerConfig.signatureAlgorithm',
						'providerConfig.alternativeSignatureAlgorithm'
					]
				},
				{
					id: 'certificatePolicies',
					label: 'Certificate Policies',
					collapsible: true,
					fields: [
						'providerConfig.certificatePolicies',
						'providerConfig.certificatePoliciesCritical'
					]
				},
				{
					id: 'basicConstraints',
					label: 'Basic Constraints',
					description:
						'Path length and CA capability encoded in issued certificates.',
					collapsible: true,
					fields: [
						'providerConfig.maxPathLength',
						'providerConfig.maxPathLengthZero',
						'providerConfig.basicConstraintsValid'
					]
				},
				{
					id: 'keyIdentifiers',
					label: 'Key Identifiers',
					description:
						'Authority and subject key identifier extensions on issued certificates.',
					collapsible: true,
					fields: [
						'providerConfig.includeAuthorityKeyIdentifier',
						'providerConfig.akiHashAlgorithm',
						'providerConfig.includeSubjectKeyIdentifier',
						'providerConfig.skiHashAlgorithm'
					]
				},
				{
					id: 'keyUsage',
					label: 'Key Usage',
					description: 'Key usage bits asserted on issued certificates.',
					collapsible: true,
					fields: [
						'providerConfig.useKeyUsage',
						'providerConfig.keyUsageCritical',
						'providerConfig.keyUsages',
						'providerConfig.removeEncryptionUsageOnEccKeys'
					]
				},
				{
					id: 'extendedKeyUsage',
					label: 'Extended Key Usage',
					description: 'Extended key usages asserted on issued certificates.',
					collapsible: true,
					fields: [
						'providerConfig.useExtendedKeyUsage',
						'providerConfig.extendedKeyUsageCritical',
						'providerConfig.extendedKeyUsages',
						'providerConfig.customExtKeyUsageIds'
					]
				},
				{
					id: 'alternativeNames',
					label: 'Alternative Names',
					description:
						'Subject and issuer alternative name extension handling.',
					collapsible: true,
					fields: [
						'providerConfig.useSubjectAlternativeName',
						'providerConfig.subjectAlternativeNameCritical',
						'providerConfig.useIssuerAlternativeName',
						'providerConfig.issuerAlternativeNameCritical'
					]
				},
				{
					id: 'nameConstraints',
					label: 'Name Constraints',
					description: 'Name constraints extension handling.',
					collapsible: true,
					fields: [
						'providerConfig.useNameConstraints',
						'providerConfig.nameConstraintsCritical'
					]
				},
				{
					id: 'csrOverrides',
					label: 'CSR Overrides & OID Policy',
					description:
						'Whether requesters may override subject DN, key usages, or extensions — and which OIDs may be overridden.',
					collapsible: true,
					fields: [
						'providerConfig.allowCsrSubjectDnOverride',
						'providerConfig.allowCsrKeyUsageOverride',
						'providerConfig.allowCsrExtensionOverride',
						'providerConfig.oidListIsAllowlist',
						'providerConfig.oidList'
					]
				},
				{
					id: 'crlDistributionPoints',
					label: 'CRL Distribution Points',
					description:
						'CRL and delta CRL distribution point extension handling.',
					collapsible: true,
					fields: [
						'providerConfig.useCrlDistributionPoints',
						'providerConfig.crlDistributionPointsCritical',
						'providerConfig.useCaDefinedCdp',
						'providerConfig.crlDistributionPointUris',
						'providerConfig.useDeltaCrlDistributionPoints',
						'providerConfig.useCaDefinedDeltaCdp',
						'providerConfig.deltaCrlDistributionPointUris'
					]
				},
				{
					id: 'authorityInformationAccess',
					label: 'Authority Information Access',
					description:
						'OCSP and issuer URI extension handling on issued certificates.',
					collapsible: true,
					fields: [
						'providerConfig.useAuthorityInformationAccess',
						'providerConfig.useCaDefinedOcspUri',
						'providerConfig.ocspUris',
						'providerConfig.useCaDefinedIssuerUri',
						'providerConfig.issuerUris',
						'providerConfig.ocspNoCheck'
					]
				},
				{
					id: 'naming',
					label: 'Common Name Affixes',
					description:
						'Prefix and suffix applied to the common name on issued certificates.',
					collapsible: true,
					fields: ['providerConfig.cnPrefix', 'providerConfig.cnSuffix']
				}
			],
			queryFields: {
				'providerConfig.customCertificateExtIds': {
					method: getCustomCertificateExtensionList,
					requestSchema: GetCustomCertificateExtensionListRequestSchema,
					listItemSchema: CustomCertificateExtensionSchema,
					valueField: 'id',
					labelField: 'name',
					displayFields: ['id', 'name', 'description'],
					searchFields: ['id', 'name'],
					pageSize: 10,
					createUrl: resolve('/extensions/ext/create'),
					itemName: 'Custom Certificate Extension'
				},
				'providerConfig.customExtKeyUsageIds': {
					method: getCustomExtKeyUsageList,
					requestSchema: GetCustomExtKeyUsageListRequestSchema,
					listItemSchema: CustomExtKeyUsageSchema,
					valueField: 'id',
					labelField: 'name',
					displayFields: ['id', 'name', 'description'],
					searchFields: ['id', 'name'],
					pageSize: 10,
					createUrl: resolve('/extensions/eku/create'),
					itemName: 'Custom EKU'
				}
			},
			conditionsMap: {
				'providerConfig.maxPathLength': conditions.anyOr(
					conditions.compute((data) => {
						const cfg = (data as Record<string, unknown>).providerConfig as
							Record<string, unknown> | undefined;
						if (cfg?.maxPathLengthZero && cfg.maxPathLength === undefined) {
							return 0;
						}
						return undefined;
					}),
					conditions.hideWhen('purpose', 'END_ENTITY'),
					conditions.disableWhen('providerConfig.basicConstraintsValid', false)
				),

				'providerConfig.maxPathLengthZero': conditions.compute((data) => {
					const cfg = (data as Record<string, unknown>).providerConfig as
						Record<string, unknown> | undefined;
					return cfg?.maxPathLength === 0;
				}),

				'providerConfig.availableKeyTypes': conditions.switchOn('purpose', {
					ROOT_CA: {
						description:
							"Key types allowed for the root CA's key. A root CA self signs, so this key also produces the certificate signature."
					},
					SUB_CA: {
						description:
							"Key types allowed for the sub-CA's key. The parent CA's signing key is configured on the parent CA itself."
					},
					END_ENTITY: {
						description:
							"Key types allowed for the end entity's key. The issuing CA's signing key is configured on the CA itself."
					}
				}),

				'providerConfig.signatureAlgorithm': conditions.when(
					'purpose',
					'ROOT_CA',
					conditions.all(
						conditions.set({
							description:
								'Algorithm the root CA self signs with. The subject key is also the signing key, so options are limited to the selected subject key types.'
						}),
						keyAlgorithmConditions.signatureAlgorithmForKeyTypes(
							'providerConfig.availableKeyTypes'
						)
					)
				),

				'providerConfig.alternativeSignatureAlgorithm': conditions.when(
					'purpose',
					'ROOT_CA',
					conditions.all(
						conditions.set({
							description:
								'Alternative algorithm the root CA self signs with. Options are limited to the selected alternative subject key types.'
						}),
						keyAlgorithmConditions.signatureAlgorithmForKeyTypes(
							'providerConfig.availableAlternativeKeyTypes'
						)
					)
				),

				'providerConfig.includeSubjectKeyIdentifier': conditions.switchOn(
					'purpose',
					{
						ROOT_CA: { value: true },
						SUB_CA: { value: true }
					}
				),

				'providerConfig.skiHashAlgorithm': conditions.disableWhen(
					'providerConfig.includeSubjectKeyIdentifier',
					false
				),

				'providerConfig.akiHashAlgorithm': conditions.disableWhen(
					'providerConfig.includeAuthorityKeyIdentifier',
					false
				),

				'providerConfig.keyUsageCritical': conditions.showWhen(
					'providerConfig.useKeyUsage',
					true
				),
				'providerConfig.keyUsages': conditions.showWhen(
					'providerConfig.useKeyUsage',
					true
				),
				'providerConfig.removeEncryptionUsageOnEccKeys': conditions.showWhen(
					'providerConfig.useKeyUsage',
					true
				),

				'providerConfig.extendedKeyUsageCritical': conditions.showWhen(
					'providerConfig.useExtendedKeyUsage',
					true
				),
				'providerConfig.extendedKeyUsages': conditions.showWhen(
					'providerConfig.useExtendedKeyUsage',
					true
				),
				'providerConfig.customExtKeyUsageIds': conditions.showWhen(
					'providerConfig.useExtendedKeyUsage',
					true
				),

				'providerConfig.subjectAlternativeNameCritical': conditions.showWhen(
					'providerConfig.useSubjectAlternativeName',
					true
				),

				'providerConfig.issuerAlternativeNameCritical': conditions.showWhen(
					'providerConfig.useIssuerAlternativeName',
					true
				),

				'providerConfig.nameConstraintsCritical': conditions.showWhen(
					'providerConfig.useNameConstraints',
					true
				),

				'providerConfig.crlDistributionPointsCritical': conditions.showWhen(
					'providerConfig.useCrlDistributionPoints',
					true
				),
				'providerConfig.useCaDefinedCdp': conditions.showWhen(
					'providerConfig.useCrlDistributionPoints',
					true
				),
				'providerConfig.crlDistributionPointUris': conditions.all(
					conditions.showWhen('providerConfig.useCrlDistributionPoints', true),
					conditions.hideWhen('providerConfig.useCaDefinedCdp', true)
				),
				'providerConfig.useCaDefinedDeltaCdp': conditions.showWhen(
					'providerConfig.useDeltaCrlDistributionPoints',
					true
				),
				'providerConfig.deltaCrlDistributionPointUris': conditions.all(
					conditions.showWhen(
						'providerConfig.useDeltaCrlDistributionPoints',
						true
					),
					conditions.hideWhen('providerConfig.useCaDefinedDeltaCdp', true)
				),

				'providerConfig.useCaDefinedOcspUri': conditions.showWhen(
					'providerConfig.useAuthorityInformationAccess',
					true
				),
				'providerConfig.ocspUris': conditions.all(
					conditions.showWhen(
						'providerConfig.useAuthorityInformationAccess',
						true
					),
					conditions.hideWhen('providerConfig.useCaDefinedOcspUri', true),
					rootAiaUriCondition(rootOcspUriTemplateAliases)
				),
				'providerConfig.useCaDefinedIssuerUri': conditions.showWhen(
					'providerConfig.useAuthorityInformationAccess',
					true
				),
				'providerConfig.issuerUris': conditions.all(
					conditions.showWhen(
						'providerConfig.useAuthorityInformationAccess',
						true
					),
					conditions.hideWhen('providerConfig.useCaDefinedIssuerUri', true),
					rootAiaUriCondition(rootIssuerUriTemplateAliases)
				),

				'providerConfig.oidListIsAllowlist': csrExtensionPolicyVisible,

				'providerConfig.oidList': conditions.all(
					csrExtensionPolicyVisible,
					conditions.switchOn('providerConfig.oidListIsAllowlist', {
						true: { props: { isAllowlist: true } }
					})
				)
			},
			templateFields: {
				'providerConfig.crlDistributionPointUris': uriTemplateAliases,
				'providerConfig.deltaCrlDistributionPointUris': uriTemplateAliases,
				'providerConfig.ocspUris': uriTemplateAliases,
				'providerConfig.issuerUris': issuerUriTemplateAliases
			}
		},
		endEntityProfile: {
			schemas: {
				formSchema: EndEntityProfileConfigSchema,
				zodSchema: endEntityProfileConfigZodSchema
			},
			labelMap: {
				'providerConfig.subjectDnAttributes': 'Subject DN Attributes',
				'providerConfig.subjectAlternativeNameAttributes':
					'Subject Alternative Name Attributes',
				'providerConfig.useNameConstraintsPermitted':
					'Use Permitted Name Constraints',
				'providerConfig.nameConstraintsPermittedRequired':
					'Permitted Name Constraints Required',
				'providerConfig.useNameConstraintsExcluded':
					'Use Excluded Name Constraints',
				'providerConfig.nameConstraintsExcludedRequired':
					'Excluded Name Constraints Required',
				'providerConfig.useCustomCertificateExts':
					'Allow End Entity Custom Certificate Extensions'
			},
			fieldConfigs: {
				'providerConfig.subjectDnAttributes': {
					description:
						'Ordered allowlist of subject DN fields. Add one slot for each value the end entity may contain.'
				},
				'providerConfig.subjectAlternativeNameAttributes': {
					description:
						'Ordered allowlist of subject alternative names. Add one slot for each SAN value the end entity may contain.'
				},
				'providerConfig.useCustomCertificateExts': {
					description:
						'Allow end entities to add custom certificate extensions in addition to those configured by the certificate profile.'
				},
				'providerConfig.useNameConstraintsPermitted': {
					description: 'Allow end entities to carry permitted name constraints.'
				},
				'providerConfig.nameConstraintsPermittedRequired': {
					description: 'Require permitted name constraints on end entities.'
				},
				'providerConfig.useNameConstraintsExcluded': {
					description: 'Allow end entities to carry excluded name constraints.'
				},
				'providerConfig.nameConstraintsExcludedRequired': {
					description: 'Require excluded name constraints on end entities.'
				}
			},
			fieldGroups: [
				{
					id: 'subjectNames',
					label: 'Subject & Alternative Names',
					description:
						'Subject DN and SAN attribute slots end entities may fill.',
					collapsible: true,
					fields: [
						'providerConfig.subjectDnAttributes',
						'providerConfig.subjectAlternativeNameAttributes'
					]
				},
				{
					id: 'nameConstraints',
					label: 'Name Constraints',
					description:
						'Whether end entities may carry permitted or excluded name constraints.',
					collapsible: true,
					fields: [
						'providerConfig.useNameConstraintsPermitted',
						'providerConfig.nameConstraintsPermittedRequired',
						'providerConfig.useNameConstraintsExcluded',
						'providerConfig.nameConstraintsExcludedRequired'
					]
				}
			],
			conditionsMap: {
				'*.oid': (data) => {
					const attrType = getAttributeType(data as Record<string, unknown>);
					const visible =
						attrType === 'SUBJECT_DN_ATTR_TYPE_OID' ||
						attrType === 'SAN_ATTR_TYPE_OID' ||
						attrType === 'SAN_ATTR_TYPE_HW_MODULE';
					if (!visible) {
						return { visible: false, value: RESET_TO_DEFAULT };
					}

					if (attrType === 'SAN_ATTR_TYPE_HW_MODULE') {
						return {
							visible: true,
							required: true,
							label: 'Hardware Module Type OID',
							description:
								'OID identifying the hardware module type (e.g. 1.3.6.1.4.1.52332.2).',
							placeholder: '1.3.6.1.4.1.52332.2'
						};
					}

					if (attrType === 'SAN_ATTR_TYPE_OID') {
						return {
							visible: true,
							required: true,
							label: 'OtherName OID',
							description: 'OID for the custom OtherName type.',
							placeholder: '1.2.3.4'
						};
					}

					return {
						visible: true,
						required: true,
						label: 'Custom DN OID',
						description: 'OID for the custom directory attribute.',
						placeholder: '1.2.3.4'
					};
				},

				'*.attributeValue': (data) => {
					const attrType = getAttributeType(data as Record<string, unknown>);
					if (attrType === 'SAN_ATTR_TYPE_HW_MODULE') {
						return {
							label: 'Hardware Module Serial (Hex)',
							description: 'Hex serial value of the hardware module.',
							placeholder: '000D6FFFFE20C01C',
							required: true
						};
					}
					if (
						attrType === 'SAN_ATTR_TYPE_OID' ||
						attrType === 'SUBJECT_DN_ATTR_TYPE_OID'
					) {
						return {
							description: 'Value for the chosen OID.'
						};
					}
					return {};
				},

				'providerConfig.nameConstraintsPermittedRequired': conditions.showWhen(
					'providerConfig.useNameConstraintsPermitted',
					true
				),
				'providerConfig.nameConstraintsExcludedRequired': conditions.showWhen(
					'providerConfig.useNameConstraintsExcluded',
					true
				)
			}
		},
		endEntity: {
			schemas: {
				formSchema: EndEntityConfigSchema,
				zodSchema: endEntityConfigZodSchema
			},
			labelMap: {
				'providerConfig.subjectDnAttributes': 'Subject DN Attributes',
				'providerConfig.subjectAlternativeNameAttributes':
					'Subject Alternative Name Attributes',
				'providerConfig.permittedDnsDomains': 'Permitted DNS Domains',
				'providerConfig.permittedIpRanges': 'Permitted IP Ranges',
				'providerConfig.permittedEmailAddresses': 'Permitted Email Addresses',
				'providerConfig.permittedUriDomains': 'Permitted URI Domains',
				'providerConfig.excludedDnsDomains': 'Excluded DNS Domains',
				'providerConfig.excludedIpRanges': 'Excluded IP Ranges',
				'providerConfig.excludedEmailAddresses': 'Excluded Email Addresses',
				'providerConfig.excludedUriDomains': 'Excluded URI Domains',
				'providerConfig.customCertificateExtIds':
					'Custom Certificate Extensions'
			},
			fieldConfigs: {
				'providerConfig.subjectDnAttributes': {
					description:
						"Subject DN attributes for this end entity's certificate."
				},
				'providerConfig.subjectAlternativeNameAttributes': {
					description:
						"Subject alternative names for this end entity's certificate."
				},
				'providerConfig.permittedDnsDomains': {
					description:
						"DNS namespaces this end entity's certificates may assert."
				},
				'providerConfig.permittedIpRanges': {
					description: "CIDR ranges this end entity's certificates may assert."
				},
				'providerConfig.permittedEmailAddresses': {
					description:
						"Email domains or mailboxes this end entity's certificates may assert."
				},
				'providerConfig.permittedUriDomains': {
					description: "URI domains this end entity's certificates may assert."
				},
				'providerConfig.excludedDnsDomains': {
					description:
						"DNS namespaces this end entity's certificates must not assert."
				},
				'providerConfig.excludedIpRanges': {
					description:
						"CIDR ranges this end entity's certificates must not assert."
				},
				'providerConfig.excludedEmailAddresses': {
					description:
						"Email domains or mailboxes this end entity's certificates must not assert."
				},
				'providerConfig.excludedUriDomains': {
					description:
						"URI domains this end entity's certificates must not assert."
				},
				'providerConfig.customCertificateExtIds': {
					description:
						"Custom certificate extensions to request on this end entity's certificate."
				}
			},
			fieldGroups: [
				{
					id: 'subjectNames',
					label: 'Subject & Alternative Names',
					description:
						"Subject DN and SAN attributes for this end entity's certificate.",
					collapsible: true,
					fields: [
						'providerConfig.subjectDnAttributes',
						'providerConfig.subjectAlternativeNameAttributes'
					]
				},
				{
					id: 'nameConstraints',
					label: 'Name Constraints',
					description:
						"Namespaces this end entity's certificates may or may not assert.",
					collapsible: true,
					fields: [
						'providerConfig.permittedDnsDomains',
						'providerConfig.permittedIpRanges',
						'providerConfig.permittedEmailAddresses',
						'providerConfig.permittedUriDomains',
						'providerConfig.excludedDnsDomains',
						'providerConfig.excludedIpRanges',
						'providerConfig.excludedEmailAddresses',
						'providerConfig.excludedUriDomains'
					]
				}
			],
			queryFields: {
				'providerConfig.customCertificateExtIds': {
					method: getCustomCertificateExtensionList,
					requestSchema: GetCustomCertificateExtensionListRequestSchema,
					listItemSchema: CustomCertificateExtensionSchema,
					valueField: 'id',
					labelField: 'name',
					displayFields: ['id', 'oid', 'name', 'description'],
					searchFields: ['id', 'name', 'oid'],
					pageSize: 10,
					createUrl: resolve('/extensions/ext/create'),
					itemName: 'Extension'
				}
			},
			conditionsMap: {
				'*.oid': (data) => {
					const attrType = getAttributeType(data as Record<string, unknown>);
					const visible =
						attrType === 'SUBJECT_DN_ATTR_TYPE_OID' ||
						attrType === 'SAN_ATTR_TYPE_OID' ||
						attrType === 'SAN_ATTR_TYPE_HW_MODULE';
					if (!visible) {
						return { visible: false, value: RESET_TO_DEFAULT };
					}

					if (attrType === 'SAN_ATTR_TYPE_HW_MODULE') {
						return {
							visible: true,
							required: true,
							label: 'Hardware Module Type OID',
							description:
								'OID identifying the hardware module type (e.g. 1.3.6.1.4.1.52332.2).',
							placeholder: '1.3.6.1.4.1.52332.2'
						};
					}

					if (attrType === 'SAN_ATTR_TYPE_OID') {
						return {
							visible: true,
							required: true,
							label: 'OtherName OID',
							description: 'OID for the custom OtherName type.',
							placeholder: '1.2.3.4'
						};
					}

					return {
						visible: true,
						required: true,
						label: 'Custom DN OID',
						description: 'OID for the custom directory attribute.',
						placeholder: '1.2.3.4'
					};
				},

				'*.attributeValue': (data) => {
					const attrType = getAttributeType(data as Record<string, unknown>);
					if (attrType === 'SAN_ATTR_TYPE_HW_MODULE') {
						return {
							label: 'Hardware Module Serial (Hex)',
							description: 'Hex serial value of the hardware module.',
							placeholder: '000D6FFFFE20C01C',
							required: true
						};
					}
					if (
						attrType === 'SAN_ATTR_TYPE_OID' ||
						attrType === 'SUBJECT_DN_ATTR_TYPE_OID'
					) {
						return {
							description: 'Value for the chosen OID.'
						};
					}
					return {};
				}
			}
		}
	});
}
