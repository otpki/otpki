import type { DescMessage, DescMethodUnary, Message } from '@bufbuild/protobuf';
import { type Any, anyIs, anyPack, anyUnpack } from '@bufbuild/protobuf/wkt';

import ProviderTabs from '#lib/components/pki/ProviderTabs.svelte';
import {
	AuthorityConfigSchema,
	CertificateProfileConfigSchema
} from '#lib/gen/plugin-libs/x509/gen/otpki/public/plugin/certificate_authority/x509/v1/x509_pb';
import {
	rootIssuerUriTemplateAliases,
	rootOcspUriTemplateAliases,
	validateRootAiaUris
} from '#lib/gen/plugin-libs/x509/schemas';
import { callUnaryMethod, getTransport } from '#lib/pki-query';
import { pluginRegistry } from '#lib/plugins/compiled';
import {
	caCreateSchema,
	caUpdateSchema
} from '#lib/types/schemas/caFormSchema';
import { conditions, RESET_TO_DEFAULT } from '#lib/utils/form-conditions';
import {
	joinSanAttributeValues,
	splitSanAttributeValues
} from '#lib/utils/x509-ca';
import { ApprovalProfileSchema } from '#proto/otpki/common/auth/v1/auth_pb';
import {
	CertificateAuthorityIssuer,
	CertificateAuthoritySchema
} from '#proto/otpki/common/core/certificate_authority/v1/certificate_authority_pb';
import { CertificateProfileSchema } from '#proto/otpki/common/core/certificate_profile/v1/certificate_profile_pb';
import { KeySchema } from '#proto/otpki/common/core/key/v1/key_pb';
import { PublisherSchema } from '#proto/otpki/common/core/publisher/v1/publisher_pb';
import { GetApprovalProfileListRequestSchema } from '#proto/otpki/public/auth/approval_profile/v1/approval_profile_pb';
import { getApprovalProfileList } from '#proto/otpki/public/auth/approval_profile/v1/approval_profile-ApprovalProfileService_connectquery';
import {
	CreateCertificateAuthorityRequestSchema,
	GetCertificateAuthorityListRequestSchema,
	UpdateCertificateAuthorityRequestSchema
} from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority_pb';
import {
	createCertificateAuthority,
	getCertificateAuthority,
	getCertificateAuthorityList,
	updateCertificateAuthority
} from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority-CertificateAuthorityService_connectquery';
import { GetCertificateProfileListRequestSchema } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile_pb';
import {
	getCertificateProfile,
	getCertificateProfileList
} from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile-CertificateProfileService_connectquery';
import { GetKeyListRequestSchema } from '#proto/otpki/public/issuance/key/v1/key_pb';
import { getKeyList } from '#proto/otpki/public/issuance/key/v1/key-KeyService_connectquery';
import { GetPublisherListRequestSchema } from '#proto/otpki/public/issuance/publisher/v1/publisher_pb';
import { getPublisherList } from '#proto/otpki/public/issuance/publisher/v1/publisher-PublisherService_connectquery';
import { resolve } from '$app/paths';
import type { RouteId } from '$app/types';

import type { EntityDescriptor } from './types';
import { advancedFieldMarkers, withAdvancedProviderOptions } from './types';

// Niche providerConfig internals hidden in simple mode — name constraints
// and CRL validity/partition tuning are not things you typically set when
// hand-building a PKI with openssl. Distribution URIs stay visible (CDP/OCSP
// are commonly configured on CAs) minus delta CRLs.
const providerAdvanced = {
	groups: ['nameConstraints', 'crlSettings'],
	fields: [
		'providerConfig.alternativeSignatureAlgorithm',
		'providerConfig.deltaCrlDistributionPointUris',
		'providerConfig.customCertificateExtIds',
		// crlSettings group members — marking them at top level lets
		// MutationForm's advancedPaths scan see loaded CRL config and
		// auto-enable advanced mode so the "Generate CRLs" toggle shows on.
		// (providerConfig.crlGeneration itself is form-only, never loaded.)
		'providerConfig.crlValidityPeriod',
		'providerConfig.deltaCrlValidityPeriod',
		'providerConfig.crlOverlapPeriod',
		'providerConfig.crlPartitionMode',
		'providerConfig.numCrlPartitions',
		'providerConfig.crlIncludeExpired'
	]
};

const createBaseQuery = (
	method: DescMethodUnary,
	requestSchema: DescMessage,
	listItemSchema: DescMessage,
	createUrl?: RouteId,
	itemName?: string
) => ({
	method,
	requestSchema,
	listItemSchema,
	valueField: 'id',
	labelField: 'name',
	displayFields: ['id', 'name', 'description'],
	searchFields: ['id', 'name'],
	pageSize: 10,
	createUrl: createUrl
		? resolve(...([createUrl] as Parameters<typeof resolve>))
		: undefined,
	itemName
});

const baseExclude = [
	'id',
	'status',
	'createdAt',
	'updatedAt',
	'certificateChain',
	'renewedCertificates',
	'rolloverCertificateChain',
	'linkCertificates',
	'rolloverKeyId',
	'rolloverAlternativeKeyId',
	'revokedAt',
	'revocationReason'
];

const caFieldGroups = [
	{
		id: 'basic',
		label: 'Basic Information',
		fields: ['name', 'description', 'providerId'],
		collapsible: false
	},
	{
		id: 'provider',
		label: 'Provider Configuration',
		fields: ['providerConfig'],
		collapsible: false
	},
	{
		id: 'issuance',
		label: 'Issuance Configuration',
		fields: [
			'issuer',
			'issuerCertificateAuthorityId',
			'certificateProfileId',
			'keyId',
			'alternativeKeyId'
		],
		collapsible: false
	},
	{
		id: 'enrollment',
		label: 'Enrollment Behavior',
		fields: [
			'ephemeralEndEntity',
			'ephemeralCertificate',
			'leaveEndEntityUnfinished',
			'rejectKeyReuse',
			'enforceUniquePublicKeys'
		],
		collapsible: true,
		advanced: true
	},
	{
		id: 'approvals',
		label: 'Approval Profiles',
		fields: [
			'addEditEndEntityApprovalProfileId',
			'revocationApprovalProfileId',
			'caActivationApprovalProfileId',
			'keyRecoveryApprovalProfileId'
		],
		collapsible: true,
		advanced: true
	},
	{
		id: 'publishers',
		label: 'Publishers',
		fields: ['publisherIds'],
		collapsible: true,
		advanced: true
	}
];

const caLabelMap = {
	providerId: 'Provider Type',
	providerConfig: 'Provider Configuration',
	certificateProfileId: 'Certificate Profile',
	keyId: 'Key',
	alternativeKeyId: 'Alternative Key',
	issuerCertificateAuthorityId: 'Parent Certificate Authority',
	addEditEndEntityApprovalProfileId: 'Add/Edit End Entity Approval Profile',
	revocationApprovalProfileId: 'Revocation Approval Profile',
	caActivationApprovalProfileId: 'CA Activation Approval Profile',
	keyRecoveryApprovalProfileId: 'Key Recovery Approval Profile',
	publisherIds: 'Publishers'
};

const caFieldConfigs = {
	providerId: {
		label: 'Provider Type',
		description: 'Select the certificate authority provider type.',
		required: true
	},
	providerConfig: {
		label: 'Provider Configuration',
		description: 'Provider-specific settings for this certificate authority.'
	},
	name: {
		description: 'A short, human-readable name for the certificate authority.'
	},
	description: {
		description: 'An optional, longer description of the certificate authority.'
	},
	issuer: {
		description: "How this certificate authority's certificate is issued.",
		defaultValue: 'CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED'
	},
	issuerCertificateAuthorityId: {
		description:
			'The parent OTPKI managed certificate authority that signs this CA.',
		defaultValue: undefined
	},
	certificateProfileId: {
		description: 'The certificate profile used to shape the CA certificate.',
		required: true
	},
	keyId: {
		description: 'Key used to sign certificates issued by this CA.',
		defaultValue: undefined
	},
	alternativeKeyId: {
		description:
			'Optional alternative key for hybrid or dual-key certificates.',
		defaultValue: undefined,
		advanced: true
	},
	ephemeralEndEntity: {
		description: 'Do not persist end entities created through this CA.'
	},
	ephemeralCertificate: {
		description: 'Do not persist certificates issued by this CA.'
	},
	enforceUniquePublicKeys: {
		label: 'Enforce Unique Public Keys',
		description: 'Prevent different end entities from sharing a public key.'
	},
	rejectKeyReuse: {
		label: 'Enforce Key Renewal',
		description: 'Require a new public key for enrollment.'
	},
	leaveEndEntityUnfinished: {
		description:
			'Leave end entities in the NEW state after certificate issuance.'
	},
	addEditEndEntityApprovalProfileId: {
		description: 'Require approval for add/edit end entity operations.'
	},
	revocationApprovalProfileId: {
		description:
			'Require approval for revocation operations on this CA or its end entities.'
	},
	caActivationApprovalProfileId: {
		description: 'Require approval to activate or deactivate this CA.'
	},
	keyRecoveryApprovalProfileId: {
		description:
			'Require approval to mark end entities for key recovery. Used when the certificate profile does not define one.'
	},
	publisherIds: {
		description:
			'Publishers that receive certificates and revocation events from this CA.'
	}
};

const caQueryFields = {
	certificateProfileId: createBaseQuery(
		getCertificateProfileList,
		GetCertificateProfileListRequestSchema,
		CertificateProfileSchema,
		'/profiles/certificates/create',
		'Certificate Profile'
	),
	keyId: createBaseQuery(
		getKeyList,
		GetKeyListRequestSchema,
		KeySchema,
		'/keys/keys/create',
		'Key'
	),
	alternativeKeyId: createBaseQuery(
		getKeyList,
		GetKeyListRequestSchema,
		KeySchema,
		'/keys/keys/create',
		'Key'
	),
	issuerCertificateAuthorityId: {
		method: getCertificateAuthorityList,
		requestSchema: GetCertificateAuthorityListRequestSchema,
		listItemSchema: CertificateAuthoritySchema,
		valueField: 'id',
		labelField: 'name',
		displayFields: ['id', 'name', 'description'],
		searchFields: ['id', 'name'],
		pageSize: 10,
		createUrl: resolve('certificate-authorities/create'),
		itemName: 'CA'
	},
	addEditEndEntityApprovalProfileId: createBaseQuery(
		getApprovalProfileList,
		GetApprovalProfileListRequestSchema,
		ApprovalProfileSchema,
		'/profiles/approvals/create',
		'Approval Profile'
	),
	revocationApprovalProfileId: createBaseQuery(
		getApprovalProfileList,
		GetApprovalProfileListRequestSchema,
		ApprovalProfileSchema,
		'/profiles/approvals/create',
		'Approval Profile'
	),
	caActivationApprovalProfileId: createBaseQuery(
		getApprovalProfileList,
		GetApprovalProfileListRequestSchema,
		ApprovalProfileSchema,
		'/profiles/approvals/create',
		'Approval Profile'
	),
	keyRecoveryApprovalProfileId: createBaseQuery(
		getApprovalProfileList,
		GetApprovalProfileListRequestSchema,
		ApprovalProfileSchema,
		'/profiles/approvals/create',
		'Approval Profile'
	),
	publisherIds: createBaseQuery(
		getPublisherList,
		GetPublisherListRequestSchema,
		PublisherSchema,
		'/publishing/publishers/create',
		'Publisher'
	)
};

const caConditionsMap = {
	ephemeralCertificate: conditions.shortOr(
		conditions.exclusiveWith('rejectKeyReuse'),
		conditions.exclusiveWith('enforceUniquePublicKeys')
	),
	enforceUniquePublicKeys: conditions.exclusiveWith('ephemeralCertificate'),
	rejectKeyReuse: conditions.exclusiveWith('ephemeralCertificate'),
	keyId: (data: Record<string, unknown>) => {
		const external =
			typeof data.issuer === 'string' && data.issuer.endsWith('EXTERNAL_CA');
		return {
			visible: !external,
			required: !external,
			value: external ? RESET_TO_DEFAULT : undefined
		};
	},
	issuerCertificateAuthorityId: (data: Record<string, unknown>) => {
		const managed =
			typeof data.issuer === 'string' && data.issuer.endsWith('MANAGED_CA');
		return {
			visible: managed,
			required: managed,
			value: managed ? undefined : RESET_TO_DEFAULT
		};
	}
};

function splitHwModuleSanValues(res: Record<string, unknown>): void {
	const ca = res.certificateAuthority as { providerConfig?: Any } | undefined;
	if (!ca?.providerConfig) return;
	const providerConfig = ca.providerConfig as Any;
	if (anyIs(providerConfig, AuthorityConfigSchema)) {
		const cfg = anyUnpack(providerConfig, AuthorityConfigSchema);
		if (cfg) {
			splitSanAttributeValues(cfg as Record<string, unknown>);
			ca.providerConfig = anyPack(AuthorityConfigSchema, cfg);
		}
	}
}

async function prepareCertificateAuthority(
	formData: Record<string, unknown>
): Promise<Record<string, unknown>> {
	if (formData.providerConfig) {
		const providerConfig = formData.providerConfig as Record<string, unknown>;
		if (
			formData.providerId === 'x509' &&
			(formData.issuer === 'CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED' ||
				formData.issuer === CertificateAuthorityIssuer.SELF_SIGNED) &&
			typeof formData.certificateProfileId === 'string'
		) {
			const issuerError = validateRootAiaUris(
				providerConfig.issuerUris,
				rootIssuerUriTemplateAliases
			);
			const ocspError = validateRootAiaUris(
				providerConfig.ocspUris,
				rootOcspUriTemplateAliases
			);
			if (issuerError || ocspError) {
				const { profile } = await callUnaryMethod(
					getTransport(),
					getCertificateProfile,
					{ id: formData.certificateProfileId }
				);
				const config =
					profile?.providerConfig &&
					anyUnpack(profile.providerConfig, CertificateProfileConfigSchema);
				if (config?.useAuthorityInformationAccess) {
					if (config.useCaDefinedIssuerUri && issuerError) {
						throw new Error(
							'The root profile inherits the CA’s issuer URIs. ' + issuerError
						);
					}
					if (config.useCaDefinedOcspUri && ocspError) {
						throw new Error(
							'The root profile inherits the CA’s OCSP URIs. ' + ocspError
						);
					}
				}
			}
		}
		joinSanAttributeValues(providerConfig);
		// Form-only field (x509 CRL generation opt-in) — no proto counterpart.
		delete providerConfig.crlGeneration;
	}
	return { certificateAuthority: formData };
}

export const certificateAuthorityEntity: EntityDescriptor = {
	key: 'certificateAuthority',
	entityName: 'Certificate Authority',
	entityNameShort: 'CA',
	listRoute: '/certificate-authorities',
	editRoute: (id) => resolve('/certificate-authorities/[id]/edit', { id }),

	formFieldSchema: CertificateAuthoritySchema,
	zodSchema: (mode) => (mode === 'create' ? caCreateSchema : caUpdateSchema),

	createMethod: createCertificateAuthority,
	createRequestSchema: CreateCertificateAuthorityRequestSchema,
	updateMethod: updateCertificateAuthority,
	updateRequestSchema: UpdateCertificateAuthorityRequestSchema,
	getMethod: getCertificateAuthority,

	dataExtractor: (res) => {
		splitHwModuleSanValues(res as Record<string, unknown>);
		return (res as { certificateAuthority: Message }).certificateAuthority;
	},
	transformFormData: prepareCertificateAuthority,

	invalidateQueries: {
		create: ['GetCertificateAuthorityList'],
		update: ['GetCertificateAuthorityList', 'GetCertificateAuthority']
	},

	createInitialValues: {
		providerId: 'x509',
		issuer: CertificateAuthorityIssuer.SELF_SIGNED
	},

	buildFieldOptions: ({ mode }) => {
		const providerOptions =
			pluginRegistry.certificateAuthorityProviders.options();
		const mergedProviderOptions =
			pluginRegistry.certificateAuthorityProviders.mergedConfigOptions();
		return {
			exclude: [
				...baseExclude,
				...(mode === 'update' ? ['providerId'] : []),
				...(!pluginRegistry.publishers.hasPlugins() ? ['publisherIds'] : [])
			],
			fieldGroups: caFieldGroups,
			labelMap: {
				...mergedProviderOptions.labelMap,
				...caLabelMap
			},
			fieldConfigs: {
				...mergedProviderOptions.fieldConfigs,
				...advancedFieldMarkers(
					providerAdvanced.fields,
					mergedProviderOptions.fieldConfigs
				),
				...caFieldConfigs
			},
			queryFields: {
				...mergedProviderOptions.queryFields,
				...caQueryFields
			},
			fileUploadFields: {
				...mergedProviderOptions.fileUploadFields
			},
			templateFields: mergedProviderOptions.templateFields,
			anyFields: {
				providerConfig: withAdvancedProviderOptions(
					(formData: Record<string, unknown>) =>
						pluginRegistry.certificateAuthorityProviders.configSchemas(
							formData.providerId
						),
					providerAdvanced
				)
			},
			conditionsMap: {
				...mergedProviderOptions.conditionsMap,
				...caConditionsMap
			},
			componentMap: {
				providerId: {
					component: ProviderTabs,
					props: { options: providerOptions }
				}
			}
		};
	},

	list: {
		method: getCertificateAuthorityList,
		requestSchema: GetCertificateAuthorityListRequestSchema,
		listItemSchema: CertificateAuthoritySchema,
		valueField: 'id',
		labelField: 'name',
		descriptionField: 'description'
	},

	resultId: (data) =>
		(data as { certificateAuthority?: { id?: string } }).certificateAuthority
			?.id
};
