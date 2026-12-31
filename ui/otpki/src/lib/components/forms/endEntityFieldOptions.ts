import * as _ from 'lodash-es';

import ValiditySelector from '#lib/components/form/ValiditySelector.svelte';
import EndEntityRenewalField from '#lib/components/forms/EndEntityRenewalField.svelte';
import { pluginRegistry } from '#lib/plugins/compiled';
import type {
	FieldConditionFn,
	FieldConditionResult,
	FormFieldConfig,
	FormOptions
} from '#lib/types/components/form.svelte';
import { applyProfileSlots, attributes } from '#lib/utils/csr-attributes';
import {
	conditions,
	getCachedData,
	RESET_TO_DEFAULT
} from '#lib/utils/form-conditions';
import { equalsFilter } from '#lib/utils/query-helpers';
import { CertificateAuthoritySchema } from '#proto/otpki/common/core/certificate_authority/v1/certificate_authority_pb';
import {
	CertificateProfilePurpose,
	CertificateProfileSchema
} from '#proto/otpki/common/core/certificate_profile/v1/certificate_profile_pb';
import { EndEntityProfileSchema } from '#proto/otpki/common/core/end_entity_profile/v1/end_entity_profile_pb';
import { PublisherSchema } from '#proto/otpki/common/core/publisher/v1/publisher_pb';
import { GetCertificateAuthorityListRequestSchema } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority_pb';
import { getCertificateAuthorityList } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority-CertificateAuthorityService_connectquery';
import { GetCertificateProfileListRequestSchema } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile_pb';
import { getCertificateProfileList } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile-CertificateProfileService_connectquery';
import { GetEndEntityProfileListRequestSchema } from '#proto/otpki/public/issuance/end_entity_profile/v1/end_entity_profile_pb';
import { getEndEntityProfileList } from '#proto/otpki/public/issuance/end_entity_profile/v1/end_entity_profile-EndEntityProfileService_connectquery';
import { GetPublisherListRequestSchema } from '#proto/otpki/public/issuance/publisher/v1/publisher_pb';
import { getPublisherList } from '#proto/otpki/public/issuance/publisher/v1/publisher-PublisherService_connectquery';
import { resolve } from '$app/paths';

const providerIdFor = (formData: Record<string, unknown>): string =>
	String(formData.providerId ?? 'x509');

function getFilterValues(
	result: FieldConditionResult | undefined
): unknown[] | null | undefined {
	const filter = result?.props?.filter as
		{ values?: unknown[] } | null | undefined;
	if (filter === null) return null;
	if (filter === undefined) return undefined;
	return 'values' in filter ? filter.values : undefined;
}

function mergeConditionResults(
	a: FieldConditionResult | undefined,
	b: FieldConditionResult | undefined
): FieldConditionResult {
	const aValues = getFilterValues(a);
	const bValues = getFilterValues(b);

	let finalFilter: { key: string; values: unknown[] } | null = null;
	if (aValues !== undefined && aValues !== null) {
		// a constrains — intersect when b also constrains
		finalFilter = {
			key: 'id',
			values:
				bValues !== undefined && bValues !== null
					? _.intersection(aValues, bValues)
					: aValues
		};
	} else if (bValues !== undefined && bValues !== null) {
		finalFilter = { key: 'id', values: bValues };
	}

	const aProps = a?.props ?? {};
	const bProps = b?.props ?? {};

	return {
		...(a ?? {}),
		...(b ?? {}),
		disabled:
			a?.disabled ||
			b?.disabled ||
			(finalFilter !== null && (finalFilter.values?.length ?? 0) === 0),
		props: {
			...aProps,
			...bProps,
			filter: finalFilter,
			loadingQuery:
				aProps.loadingQuery ??
				bProps.loadingQuery ??
				a?.props?.loadingQuery ??
				b?.props?.loadingQuery,
			loadingMessage:
				aProps.loadingMessage ??
				bProps.loadingMessage ??
				a?.props?.loadingMessage ??
				b?.props?.loadingMessage
		},
		value:
			b?.value !== undefined
				? b.value
				: a?.value !== undefined
					? a.value
					: undefined
	};
}

const certificateProfileIdCondition: FieldConditionFn = (
	data,
	fieldValue,
	queryClient,
	fieldOptions
) => {
	const filter = conditions.includeFromForeign(
		'endEntityProfileId',
		'availableCertificateProfileIds',
		{ allOnEmpty: true }
	)(data, fieldValue, queryClient, fieldOptions);
	const defaults = conditions.applyForeignDefaults({
		sourceField: 'endEntityProfileId',
		defaultValueField: 'defaultCertificateProfileId'
	})(data, fieldValue, queryClient, fieldOptions);
	return mergeConditionResults(filter, defaults);
};

const certificateAuthorityIdCondition: FieldConditionFn = (
	data,
	fieldValue,
	queryClient,
	fieldOptions
) => {
	const eeFilter = conditions.includeFromForeign(
		'endEntityProfileId',
		'availableCertificateAuthorityIds',
		{ allOnEmpty: true }
	)(data, fieldValue, queryClient, fieldOptions);
	const cpFilter = conditions.includeFromForeign(
		'certificateProfileId',
		'allowedCertificateAuthorityIds',
		{ allOnEmpty: true }
	)(data, fieldValue, queryClient, fieldOptions);
	const merged = mergeConditionResults(eeFilter, cpFilter);
	const defaults = conditions.applyForeignDefaults({
		sourceField: 'endEntityProfileId',
		defaultValueField: 'defaultCertificateAuthorityId'
	})(data, fieldValue, queryClient, fieldOptions);
	return mergeConditionResults(merged, defaults);
};

const emptyProfileId = '00000000-0000-7000-8000-000000000001';

function attributeCondition(
	kind: 'subjectDnAttributes' | 'subjectAlternativeNameAttributes'
): FieldConditionFn {
	return (data, fieldValue, queryClient, fieldOptions) => {
		const profile = getCachedData(
			queryClient,
			fieldOptions,
			'endEntityProfileId'
		).find((record) => _.get(record, 'id') === data.endEntityProfileId);
		const certificateProfile = getCachedData(
			queryClient,
			fieldOptions,
			'certificateProfileId'
		).find((record) => _.get(record, 'id') === data.certificateProfileId);
		const config = _.get(certificateProfile, 'providerConfig');
		const isEmptyProfile = data.endEntityProfileId === emptyProfileId;
		const isSan = kind === 'subjectAlternativeNameAttributes';
		const slots = attributes(_.get(profile, `providerConfig.${kind}`));
		const oidListed = _.includes(_.get(config, 'oidList', []), '2.5.29.17');
		const oidPermitted =
			(_.get(config, 'oidListIsAllowlist') === true) === oidListed;
		const override =
			_.get(
				config,
				isSan ? 'allowCsrExtensionOverride' : 'allowCsrSubjectDnOverride'
			) === true;
		const sanEnabled = _.get(config, 'useSubjectAlternativeName') === true;
		const csrImportOnlyWhenEmpty =
			!override && isEmptyProfile && slots.length === 0;
		const csrImportAllowed = Boolean(
			profile &&
			certificateProfile &&
			(!isSan || (sanEnabled && oidPermitted)) &&
			(override || csrImportOnlyWhenEmpty)
		);
		const blocked =
			certificateProfile &&
			((isSan && !sanEnabled) ||
				(profile &&
					slots.length === 0 &&
					!isEmptyProfile &&
					!(override && (!isSan || oidPermitted))));
		if (blocked)
			return {
				visible: false,
				value: [],
				props: { allowedItems: [], csrImportAllowed: false }
			};
		return {
			...(slots.length > 0 && {
				visible: true,
				foreign: true,
				value: applyProfileSlots(slots, attributes(fieldValue))
			}),
			props: {
				...(slots.length > 0 && {
					allowedItems: slots,
					itemsModifiable: false
				}),
				csrImportAllowed,
				csrImportOnlyWhenEmpty
			}
		};
	};
}

// Policy changes clear hidden values even in edit forms with untouched data.
function certificateProfileControl(
	condition: FieldConditionFn,
	flag: string
): FieldConditionFn {
	return (data, value, queryClient, fieldOptions) => {
		const result = condition(data, value, queryClient, fieldOptions);
		const profile = getCachedData(
			queryClient,
			fieldOptions,
			'certificateProfileId'
		).find((record) => _.get(record, 'id') === data.certificateProfileId);
		if (result?.visible === false || (profile && _.get(profile, flag) !== true))
			return { visible: false, value: RESET_TO_DEFAULT };
		return result;
	};
}

// keyRecoverable follows the EE profile: hidden unless the profile enables key
// recovery, defaulted from the profile flag, and forced on (read-only) when the
// profile requires it.
const keyRecoverableCondition: FieldConditionFn = (
	data,
	fieldValue,
	queryClient,
	fieldOptions
) => {
	const result = conditions.applyForeignDefaults({
		sourceField: 'endEntityProfileId',
		defaultValueField: 'keyRecoverable',
		visibilityField: 'useKeyRecoverable'
	})(data, fieldValue, queryClient, fieldOptions);
	const sourceValue = _.get(data, 'endEntityProfileId');
	const sourceRecord = getCachedData(
		queryClient,
		fieldOptions,
		'endEntityProfileId'
	).find(
		(r) =>
			typeof r === 'object' &&
			r !== null &&
			(r as { id?: string }).id === sourceValue
	) as Record<string, unknown> | undefined;
	if (sourceRecord?.keyRecoverableRequired) {
		// Required wins over use=false on the backend, so keep the checkbox
		// visible and forced on even when the profile disables editing.
		return { ...result, visible: true, disabled: true, value: true };
	}
	return result;
};

const endEntityProviderOptions =
	pluginRegistry.certificateAuthorityProviders.mergedEndEntityOptions();

export function buildEndEntityFieldOptions(
	mode: 'create' | 'update'
): FormOptions {
	const base: FormOptions = {
		exclude: [
			'id',
			'createdAt',
			'updatedAt',
			'passwordClear',
			'providerId',
			// status renders via extraFields in update mode; meaningless on create
			'status',
			...(mode === 'create' ? ['remainingRequests'] : []),
			...(!pluginRegistry.publishers.hasPlugins() ? ['publisherIds'] : [])
		],
		fieldGroups: [
			{
				id: 'profile_selection',
				label: 'End Entity Profile',
				description: '',
				fields: ['endEntityProfileId'],
				collapsible: false
			},
			{
				id: 'identity',
				label: 'Identity Settings',
				description: '',
				fields: ['loginId', 'displayName', 'email', 'password', 'description'],
				collapsible: false
			},
			{
				id: 'profiles',
				label: pluginRegistry.publishers.hasPlugins()
					? 'Certificate Profile, CA & Publishers'
					: 'Certificate Profile & CA',
				description: '',
				fields: [
					'certificateProfileId',
					'certificateAuthorityId',
					'publisherIds'
				],
				collapsible: true,
				defaultExpanded: true
			},
			{
				id: 'validity',
				label: 'Validity Period',
				description: '',
				fields: [
					'validityStartTimeOffset',
					'validityStartDate',
					'validityEndTimeOffset',
					'validityEndDate'
				],
				collapsible: true,
				defaultExpanded: false
			},
			{
				id: 'provider_config',
				label: 'Provider Configuration',
				description:
					'X.509 specific settings populated from the end entity profile',
				fields: ['providerConfig'],
				collapsible: true,
				defaultExpanded: true
			},
			{
				id: 'renewal',
				label: 'Enrollment Access',
				description: '',
				fields: ['status', 'remainingRequests', 'keyRecoverable'],
				collapsible: false
			}
		],
		componentMap: {
			status: {
				component: EndEntityRenewalField,
				props: {
					id: 'end-entity-enrollment-access-status'
				}
			},
			validityEndDate: {
				component: ValiditySelector,
				props: {
					endDateField: 'validityEndDate',
					noExpirationLabel: 'No Expiration'
				}
			}
		},

		extraFields:
			mode === 'update'
				? ([
						{ name: 'status', type: 'custom', label: 'Enrollment Access' }
					] satisfies FormFieldConfig[])
				: [],
		labelMap: {
			...endEntityProviderOptions.labelMap,
			endEntityProfileId: 'End Entity Profile',
			certificateProfileId: 'Certificate Profile',
			certificateAuthorityId: 'Certificate Authority',
			publisherIds: 'Publishers',
			validityEndDate: 'Validity',
			remainingRequests: 'Remaining Requests',
			keyRecoverable: 'Key Recoverable'
		},
		fieldConfigs: {
			...endEntityProviderOptions.fieldConfigs,
			password: {
				type: 'secret',
				props: { alwaysEditable: mode === 'create' }
			},
			remainingRequests: {
				type: 'number' as const,
				label: 'Remaining Requests',
				description:
					'Current number of successful enrollment requests still available for this end entity.',
				disabled: true
			},
			keyRecoverable: {
				description:
					'Archive server-generated private keys for this end entity so they can be recovered later.'
			}
		},
		templateFields: endEntityProviderOptions.templateFields,
		anyFields: {
			providerConfig: (formData) =>
				pluginRegistry.certificateAuthorityProviders.endEntityConfigSchemas(
					providerIdFor(formData)
				)
		},
		queryFields: {
			...endEntityProviderOptions.queryFields,
			endEntityProfileId: {
				method: getEndEntityProfileList,
				requestSchema: GetEndEntityProfileListRequestSchema,
				listItemSchema: EndEntityProfileSchema,
				valueField: 'id',
				labelField: 'name',
				displayFields: ['id', 'name', 'description'],
				searchFields: ['id', 'name'],
				pageSize: 10,
				createUrl: resolve('profiles/endentities/create'),
				itemName: 'End Entity Profile'
			},
			certificateProfileId: {
				method: getCertificateProfileList,
				requestSchema: GetCertificateProfileListRequestSchema,
				listItemSchema: CertificateProfileSchema,
				valueField: 'id',
				labelField: 'name',
				displayFields: ['id', 'name', 'description', 'purpose'],
				searchFields: ['id', 'name'],
				pageSize: 10,
				createUrl: resolve('profiles/certificates/create'),
				itemName: 'Certificate Profile',
				filters: [equalsFilter('purpose', CertificateProfilePurpose.END_ENTITY)]
			},
			certificateAuthorityId: {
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
			publisherIds: {
				method: getPublisherList,
				requestSchema: GetPublisherListRequestSchema,
				listItemSchema: PublisherSchema,
				valueField: 'id',
				labelField: 'name',
				displayFields: ['id', 'name', 'description', 'publisherType'],
				searchFields: ['id', 'name'],
				pageSize: 10,
				createUrl: resolve('publishing/publishers/create'),
				itemName: 'Publisher'
			}
		},
		conditionsMap: {
			...endEntityProviderOptions.conditionsMap,
			loginId: conditions.applyForeignDefaults({
				sourceField: 'endEntityProfileId',
				requiredField: '!loginIdAutoGenerated',
				visibilityField: '!loginIdAutoGenerated'
			}),
			email: conditions.applyForeignDefaults({
				sourceField: 'endEntityProfileId',
				defaultValueField: 'emailDomain',
				requiredField: 'emailRequired',
				visibilityField: 'useEmail'
			}),
			password: conditions.applyForeignDefaults({
				sourceField: 'endEntityProfileId',
				defaultValueField: 'defaultPassword',
				requiredField: 'passwordRequired',
				visibilityField: '!passwordAutoGenerated'
			}),
			certificateProfileId: certificateProfileIdCondition,
			certificateAuthorityId: certificateAuthorityIdCondition,
			publisherIds: conditions.includeFromForeign(
				'endEntityProfileId',
				'availablePublisherIds',
				// An empty available_publisher_ids allowlist is unrestricted,
				// like the certificate profile and CA allowlists.
				{ allOnEmpty: true }
			),
			validityStartTimeOffset: certificateProfileControl(
				conditions.applyForeignDefaults({
					sourceField: 'endEntityProfileId',
					defaultValueField: 'validityStartTimeOffset',
					modifiableField: 'validityStartTimeModifiable',
					visibilityField: 'useValidityStartTime'
				}),
				'allowValidityOverride'
			),
			validityStartDate: certificateProfileControl(
				conditions.applyForeignDefaults({
					sourceField: 'endEntityProfileId',
					defaultValueField: 'validityStartDate',
					modifiableField: 'validityStartTimeModifiable',
					visibilityField: 'useValidityStartTime'
				}),
				'allowValidityOverride'
			),
			validityEndTimeOffset: certificateProfileControl(
				conditions.applyForeignDefaults({
					sourceField: 'endEntityProfileId',
					defaultValueField: 'validityEndTimeOffset',
					modifiableField: 'validityEndTimeModifiable',
					visibilityField: 'useValidityEndTime'
				}),
				'allowValidityOverride'
			),
			validityEndDate: certificateProfileControl(
				conditions.applyForeignDefaults({
					sourceField: 'endEntityProfileId',
					defaultValueField: 'validityEndDate',
					modifiableField: 'validityEndTimeModifiable',
					visibilityField: 'useValidityEndTime'
				}),
				'allowValidityOverride'
			),
			'providerConfig.subjectDnAttributes': attributeCondition(
				'subjectDnAttributes'
			),
			'providerConfig.subjectAlternativeNameAttributes': attributeCondition(
				'subjectAlternativeNameAttributes'
			),
			'providerConfig.permittedDnsDomains': certificateProfileControl(
				conditions.checkForeignField(
					'endEntityProfileId',
					'providerConfig.useNameConstraintsPermitted'
				),
				'providerConfig.useNameConstraints'
			),
			'providerConfig.permittedIpRanges': certificateProfileControl(
				conditions.checkForeignField(
					'endEntityProfileId',
					'providerConfig.useNameConstraintsPermitted'
				),
				'providerConfig.useNameConstraints'
			),
			'providerConfig.permittedEmailAddresses': certificateProfileControl(
				conditions.checkForeignField(
					'endEntityProfileId',
					'providerConfig.useNameConstraintsPermitted'
				),
				'providerConfig.useNameConstraints'
			),
			'providerConfig.permittedUriDomains': certificateProfileControl(
				conditions.checkForeignField(
					'endEntityProfileId',
					'providerConfig.useNameConstraintsPermitted'
				),
				'providerConfig.useNameConstraints'
			),
			'providerConfig.excludedDnsDomains': certificateProfileControl(
				conditions.checkForeignField(
					'endEntityProfileId',
					'providerConfig.useNameConstraintsExcluded'
				),
				'providerConfig.useNameConstraints'
			),
			'providerConfig.excludedIpRanges': certificateProfileControl(
				conditions.checkForeignField(
					'endEntityProfileId',
					'providerConfig.useNameConstraintsExcluded'
				),
				'providerConfig.useNameConstraints'
			),
			'providerConfig.excludedEmailAddresses': certificateProfileControl(
				conditions.checkForeignField(
					'endEntityProfileId',
					'providerConfig.useNameConstraintsExcluded'
				),
				'providerConfig.useNameConstraints'
			),
			'providerConfig.excludedUriDomains': certificateProfileControl(
				conditions.checkForeignField(
					'endEntityProfileId',
					'providerConfig.useNameConstraintsExcluded'
				),
				'providerConfig.useNameConstraints'
			),
			'providerConfig.customCertificateExtIds': conditions.checkForeignField(
				'endEntityProfileId',
				'providerConfig.useCustomCertificateExts'
			),
			remainingRequests:
				mode === 'create'
					? conditions.set({ visible: false })
					: conditions.set({ visible: true, disabled: true }),
			keyRecoverable: keyRecoverableCondition
		}
	};

	return base;
}
