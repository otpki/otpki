import type { Message } from '@bufbuild/protobuf';

import OidListField from '#lib/components/form/OidListField.svelte';
import SwitchField from '#lib/components/form/SwitchField.svelte';
import ValiditySelector from '#lib/components/form/ValiditySelector.svelte';
import ProviderTabs from '#lib/components/pki/ProviderTabs.svelte';
import { pluginRegistry } from '#lib/plugins/compiled';
import { certificateProfileFormSchema } from '#lib/types/schemas/certificateProfileSchema';
import { conditions } from '#lib/utils/form-conditions';
import { ApprovalProfileSchema } from '#proto/otpki/common/auth/v1/auth_pb';
import { CertificateAuthoritySchema } from '#proto/otpki/common/core/certificate_authority/v1/certificate_authority_pb';
import {
	CertificateProfilePurpose,
	CertificateProfileSchema
} from '#proto/otpki/common/core/certificate_profile/v1/certificate_profile_pb';
import { PublisherSchema } from '#proto/otpki/common/core/publisher/v1/publisher_pb';
import { GetApprovalProfileListRequestSchema } from '#proto/otpki/public/auth/approval_profile/v1/approval_profile_pb';
import { getApprovalProfileList } from '#proto/otpki/public/auth/approval_profile/v1/approval_profile-ApprovalProfileService_connectquery';
import { GetCertificateAuthorityListRequestSchema } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority_pb';
import { getCertificateAuthorityList } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority-CertificateAuthorityService_connectquery';
import {
	CreateCertificateProfileRequestSchema,
	GetCertificateProfileListRequestSchema,
	UpdateCertificateProfileRequestSchema
} from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile_pb';
import {
	createCertificateProfile,
	getCertificateProfile,
	getCertificateProfileList,
	updateCertificateProfile
} from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile-CertificateProfileService_connectquery';
import { GetPublisherListRequestSchema } from '#proto/otpki/public/issuance/publisher/v1/publisher_pb';
import { getPublisherList } from '#proto/otpki/public/issuance/publisher/v1/publisher-PublisherService_connectquery';
import { resolve } from '$app/paths';

import type { EntityDescriptor } from './types';
import { advancedFieldMarkers, withAdvancedProviderOptions } from './types';

// Niche providerConfig internals hidden in simple mode — things you would
// not typically set when hand-building a PKI with openssl: name constraints,
// CSR override policy, extension criticality flags, custom extensions/EKUs,
// delta CRLs, issuer URIs, hybrid alternative signatures.
const providerAdvanced = {
	groups: [
		'certificatePolicies',
		'nameConstraints',
		'csrOverrides',
		'alternativeNames',
		'naming'
	],
	fields: [
		'providerConfig.certificatePolicies',
		'providerConfig.certificatePoliciesCritical',
		'providerConfig.availableAlternativeKeyTypes',
		'providerConfig.alternativeSignatureAlgorithm',
		'providerConfig.akiHashAlgorithm',
		'providerConfig.skiHashAlgorithm',
		'providerConfig.keyUsageCritical',
		'providerConfig.removeEncryptionUsageOnEccKeys',
		'providerConfig.extendedKeyUsageCritical',
		'providerConfig.customExtKeyUsageIds',
		'providerConfig.crlDistributionPointsCritical',
		'providerConfig.useDeltaCrlDistributionPoints',
		'providerConfig.useCaDefinedDeltaCdp',
		'providerConfig.deltaCrlDistributionPointUris',
		'providerConfig.ocspNoCheck',
		'providerConfig.useCaDefinedIssuerUri',
		'providerConfig.issuerUris',
		'providerConfig.customCertificateExtIds'
	]
};

export const certificateProfileEntity: EntityDescriptor = {
	key: 'certificateProfile',
	entityName: 'Certificate Profile',
	entityNameShort: 'Profile',
	listRoute: '/profiles/certificates',
	editRoute: (id) => resolve('/profiles/certificates/[id]/edit', { id }),

	formFieldSchema: CertificateProfileSchema,
	zodSchema: () => certificateProfileFormSchema,

	createMethod: createCertificateProfile,
	createRequestSchema: CreateCertificateProfileRequestSchema,
	updateMethod: updateCertificateProfile,
	updateRequestSchema: UpdateCertificateProfileRequestSchema,
	getMethod: getCertificateProfile,

	dataExtractor: (res) => (res as { profile: Message }).profile,

	invalidateQueries: {
		create: ['GetCertificateProfileList'],
		update: ['GetCertificateProfileList', 'GetCertificateProfile']
	},

	createInitialValues: {
		providerId: 'x509',
		purpose: CertificateProfilePurpose.END_ENTITY
	},

	buildFieldOptions: ({ mode }) => {
		const providerOptions =
			pluginRegistry.certificateAuthorityProviders.options();
		const mergedProfileOptions =
			pluginRegistry.certificateAuthorityProviders.mergedCertificateProfileOptions();
		return {
			exclude: [
				'validityDuration',
				'createdAt',
				'updatedAt',
				...(!pluginRegistry.publishers.hasPlugins() ? ['publisherIds'] : [])
			],
			fieldGroups: [
				{
					id: 'basic',
					label: 'Basic Settings',
					description: 'Core certificate profile configuration',
					fields: [
						'name',
						'description',
						'purpose',
						'ephemeralCertificate',
						'providerId'
					],
					collapsible: false
				},
				{
					id: 'provider',
					label: 'Provider Configuration',
					fields: ['providerConfig'],
					collapsible: false
				},
				{
					id: 'validity',
					label: 'Validity Settings',
					description: 'Certificate validity period configuration',
					fields: [
						'validityEndDate',
						'validityOffset',
						'allowValidityOverride',
						'allowExpiredValidityEndDate',
						'forbiddenExpirationDays',
						'expirationAdjustmentDirection'
					],
					collapsible: true,
					defaultExpanded: true
				},
				{
					id: 'availability',
					label: 'Available Certificate Authorities',
					fields: ['allowedCertificateAuthorityIds'],
					collapsible: true,
					defaultExpanded: false,
					advanced: true
				},
				{
					id: 'approval',
					label: 'Approval Profiles',
					fields: [
						'addEditEndEntityApprovalProfileId',
						'revocationApprovalProfileId',
						'keyRecoveryApprovalProfileId'
					],
					collapsible: true,
					defaultExpanded: false,
					advanced: true
				},
				{
					id: 'publishers',
					label: 'Publishers',
					fields: ['publisherIds'],
					collapsible: true,
					defaultExpanded: false,
					advanced: true
				}
			],
			labelMap: {
				...mergedProfileOptions.labelMap,
				purpose: 'Certificate Type',
				ephemeralCertificate: 'Ephemeral Certificates',
				validityDuration: 'Validity Duration',
				validityEndDate: 'Validity',
				validityOffset: 'Validity Offset',
				forbiddenExpirationDays: 'Forbidden Expiration Days',
				expirationAdjustmentDirection: 'Expiration Adjustment Direction',
				allowValidityOverride: 'Allow Validity Override',
				allowExpiredValidityEndDate: 'Allow Expired Validity End Date',
				allowedCertificateAuthorityIds: 'Available Certificate Authorities',
				addEditEndEntityApprovalProfileId: 'Approval Profile',
				revocationApprovalProfileId: 'Revocation Approval Profile',
				keyRecoveryApprovalProfileId: 'Key Recovery Approval Profile',
				publisherIds: 'Publishers',
				providerId: 'Provider Type',
				providerConfig: 'Provider Configuration'
			},
			fieldConfigs: {
				...mergedProfileOptions.fieldConfigs,
				...advancedFieldMarkers(
					providerAdvanced.fields,
					mergedProfileOptions.fieldConfigs
				),
				providerId: {
					disabled: mode === 'update',
					description: 'Provider type cannot be changed after creation.'
				},
				purpose: {
					description:
						'Select the type of certificate profile. Root CA and Sub CA profiles are for certificate authorities, while End Entity is for regular certificates.'
				},
				ephemeralCertificate: {
					description:
						'Issue certificates without persisting them. Cannot be combined with CRL Distribution Points, OCSP, or approval requirements. Only takes effect when the issuing CA allows ephemeral certificates.',
					advanced: true
				},
				validityEndDate: {
					description:
						'Choose either a validity duration or a fixed end time. No Expiration sets the end date to 9999-12-31 23:59:59 UTC and clears the duration.'
				},
				validityOffset: {
					description:
						'Amount of time to offset the validity start time from current time upon certificate issuance. This is often used to prevent validity issues due to clock skew on client systems.',
					advanced: true
				},
				forbiddenExpirationDays: {
					description:
						'Days of the week on which certificates should not expire. Certificate validity will be adjusted to avoid expiring on these days.',
					advanced: true
				},
				expirationAdjustmentDirection: {
					description:
						'When a certificate would expire on a forbidden day, this determines whether to adjust the expiration earlier (to the previous allowed day) or later (to the next allowed day).',
					advanced: true
				},
				allowValidityOverride: {
					description: 'Use validity settings from End Entity Profile.',
					advanced: true
				},
				allowExpiredValidityEndDate: {
					description:
						'Allow a requested not_after to be before issuance time when validity override is used.',
					advanced: true
				},
				allowedCertificateAuthorityIds: {
					description:
						'Certificate Authorities that are allowed to use this profile. Leave empty to allow all CAs.'
				},
				addEditEndEntityApprovalProfileId: {
					description:
						'Optional approval profile that defines approval requirements for certificate requests using this profile.'
				},
				revocationApprovalProfileId: {
					description:
						'Optional approval profile that defines approval requirements for revocations under this profile.'
				},
				keyRecoveryApprovalProfileId: {
					description:
						'Optional approval profile that defines approval requirements for marking end entities for key recovery under this profile. Overrides the CA fallback.'
				},
				publisherIds: {
					description:
						'Publishers that receive certificates and revocation events from CAs using this profile.'
				},
				'providerConfig.oidList': {
					custom: { component: OidListField }
				}
			},
			componentMap: {
				purpose: {
					component: SwitchField,
					props: {
						options: [
							{
								label: 'End Entity',
								value: 'CERTIFICATE_PROFILE_PURPOSE_END_ENTITY'
							},
							{ label: 'Sub CA', value: 'CERTIFICATE_PROFILE_PURPOSE_SUB_CA' },
							{
								label: 'Root CA',
								value: 'CERTIFICATE_PROFILE_PURPOSE_ROOT_CA'
							}
						]
					}
				},
				providerId: {
					component: ProviderTabs,
					props: { options: providerOptions }
				},
				validityEndDate: {
					component: ValiditySelector,
					props: {
						endDateField: 'validityEndDate',
						durationField: 'validityDuration',
						noExpirationLabel: 'No Expiration'
					}
				}
			},
			queryFields: {
				...mergedProfileOptions.queryFields,
				allowedCertificateAuthorityIds: {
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
				addEditEndEntityApprovalProfileId: {
					method: getApprovalProfileList,
					requestSchema: GetApprovalProfileListRequestSchema,
					listItemSchema: ApprovalProfileSchema,
					valueField: 'id',
					labelField: 'name',
					displayFields: ['id', 'name', 'description'],
					searchFields: ['id', 'name'],
					pageSize: 10,
					createUrl: resolve('profiles/approvals/create'),
					itemName: 'Approval Profile'
				},
				revocationApprovalProfileId: {
					method: getApprovalProfileList,
					requestSchema: GetApprovalProfileListRequestSchema,
					listItemSchema: ApprovalProfileSchema,
					valueField: 'id',
					labelField: 'name',
					displayFields: ['id', 'name', 'description'],
					searchFields: ['id', 'name'],
					pageSize: 10,
					createUrl: resolve('profiles/approvals/create'),
					itemName: 'Approval Profile'
				},
				keyRecoveryApprovalProfileId: {
					method: getApprovalProfileList,
					requestSchema: GetApprovalProfileListRequestSchema,
					listItemSchema: ApprovalProfileSchema,
					valueField: 'id',
					labelField: 'name',
					displayFields: ['id', 'name', 'description'],
					searchFields: ['id', 'name'],
					pageSize: 10,
					createUrl: resolve('profiles/approvals/create'),
					itemName: 'Approval Profile'
				},
				publisherIds: {
					method: getPublisherList,
					requestSchema: GetPublisherListRequestSchema,
					listItemSchema: PublisherSchema,
					valueField: 'id',
					labelField: 'name',
					displayFields: ['id', 'name', 'description'],
					searchFields: ['id', 'name'],
					pageSize: 10,
					createUrl: resolve('publishing/publishers/create'),
					itemName: 'Publisher'
				}
			},
			templateFields: mergedProfileOptions.templateFields,
			conditionsMap: {
				...mergedProfileOptions.conditionsMap,
				ephemeralCertificate: conditions.all(
					conditions.showWhen('purpose', 'END_ENTITY'),
					conditions.exclusiveWith('addEditEndEntityApprovalProfileId')
				),
				addEditEndEntityApprovalProfileId: conditions.exclusiveWith(
					'ephemeralCertificate'
				)
			},
			anyFields: {
				providerConfig: withAdvancedProviderOptions(
					(formData: Record<string, unknown>) =>
						pluginRegistry.certificateAuthorityProviders.certificateProfileConfigSchemas(
							formData.providerId
						),
					providerAdvanced
				)
			}
		};
	},

	list: {
		method: getCertificateProfileList,
		requestSchema: GetCertificateProfileListRequestSchema,
		listItemSchema: CertificateProfileSchema,
		valueField: 'id',
		labelField: 'name',
		descriptionField: 'description'
	},

	resultId: (data) => (data as { id?: string }).id
};
