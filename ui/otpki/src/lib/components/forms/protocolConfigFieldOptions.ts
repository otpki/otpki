import {
	conditions,
	type FormOptions,
	type QueryFieldConfig
} from '#lib/forms';
import { equalsFilter } from '#lib/utils/query-helpers';
import {
	CertificateAuthoritySchema,
	CertificateAuthorityStatus
} from '#proto/otpki/common/core/certificate_authority/v1/certificate_authority_pb';
import { CertificateProfileSchema } from '#proto/otpki/common/core/certificate_profile/v1/certificate_profile_pb';
import { EndEntitySchema } from '#proto/otpki/common/core/end_entity/v1/end_entity_pb';
import { EndEntityProfileSchema } from '#proto/otpki/common/core/end_entity_profile/v1/end_entity_profile_pb';
import { GetCertificateAuthorityListRequestSchema } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority_pb';
import { getCertificateAuthorityList } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority-CertificateAuthorityService_connectquery';
import { GetCertificateProfileListRequestSchema } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile_pb';
import { getCertificateProfileList } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile-CertificateProfileService_connectquery';
import { GetEndEntityListRequestSchema } from '#proto/otpki/public/issuance/end_entity/v1/end_entity_pb';
import { getEndEntityList } from '#proto/otpki/public/issuance/end_entity/v1/end_entity-EndEntityService_connectquery';
import { GetEndEntityProfileListRequestSchema } from '#proto/otpki/public/issuance/end_entity_profile/v1/end_entity_profile_pb';
import { getEndEntityProfileList } from '#proto/otpki/public/issuance/end_entity_profile/v1/end_entity_profile-EndEntityProfileService_connectquery';
import { resolve } from '$app/paths';

type FieldGroup = NonNullable<FormOptions['fieldGroups']>[number];

export type ProtocolFormSectionKind =
	| 'general'
	| 'issuance'
	| 'end_entity_resolution'
	| 'authentication_authorization'
	| 'protocol_behavior'
	| 'server_key_generation'
	| 'advanced';

const sectionDefaults: Record<
	ProtocolFormSectionKind,
	Omit<FieldGroup, 'fields'>
> = {
	general: {
		id: 'general',
		label: 'General',
		description: 'Name and identify this protocol configuration.',
		collapsible: false
	},
	issuance: {
		id: 'issuance',
		label: 'Issuance',
		description:
			'Select the Certificate Authority and profiles that constrain certificate issuance.',
		collapsible: false
	},
	end_entity_resolution: {
		id: 'end_entity_resolution',
		label: 'End Entity Resolution',
		description:
			'Control whether requests bind to existing End Entities and how End Entity login IDs are determined.',
		collapsible: true,
		defaultExpanded: true
	},
	authentication_authorization: {
		id: 'authentication_authorization',
		label: 'Authentication and Authorization',
		description:
			'Choose how clients and Registration Authorities authenticate and are authorized.',
		collapsible: true,
		defaultExpanded: true
	},
	protocol_behavior: {
		id: 'protocol_behavior',
		label: 'Protocol Behavior',
		description: 'Configure behavior specific to this protocol.',
		collapsible: true
	},
	server_key_generation: {
		id: 'server_key_generation',
		label: 'Server Key Generation',
		description: 'Control whether the server may generate keys for clients.',
		collapsible: true,
		defaultExpanded: false
	},
	advanced: {
		id: 'advanced',
		label: 'Advanced Settings',
		description: 'Configure less commonly changed protocol behavior.',
		collapsible: true,
		defaultExpanded: false,
		advanced: true
	}
};

export const endEntityNamingFields = [
	'loginIdScheme',
	'loginIdParts',
	'loginIdFixed',
	'loginIdRandomLength',
	'loginIdPrefix',
	'loginIdPostfix'
] as const;

export function protocolFormSection(
	kind: ProtocolFormSectionKind,
	fields: readonly string[],
	overrides: Partial<Omit<FieldGroup, 'fields'>> = {}
): FieldGroup {
	return {
		...sectionDefaults[kind],
		...overrides,
		fields: [...fields]
	};
}

export function issuanceReferenceFormOptions(): Pick<
	FormOptions,
	'labelMap' | 'queryFields'
> {
	return {
		labelMap: {
			'*.endEntityProfileId': 'End Entity Profile',
			'*.certificateProfileId': 'Certificate Profile',
			'*.certificateAuthorityId': 'Certificate Authority'
		},
		queryFields: {
			'*.endEntityProfileId': {
				method: getEndEntityProfileList,
				requestSchema: GetEndEntityProfileListRequestSchema,
				listItemSchema: EndEntityProfileSchema,
				valueField: 'id',
				labelField: 'name',
				displayFields: ['id', 'name', 'description', 'kind'],
				searchFields: ['id', 'name'],
				pageSize: 10,
				createUrl: resolve('profiles/endentities/create'),
				itemName: 'End Entity Profile'
			},
			'*.certificateProfileId': {
				method: getCertificateProfileList,
				requestSchema: GetCertificateProfileListRequestSchema,
				listItemSchema: CertificateProfileSchema,
				valueField: 'id',
				labelField: 'name',
				displayFields: ['id', 'name', 'description', 'kind'],
				searchFields: ['id', 'name'],
				pageSize: 10,
				createUrl: resolve('profiles/certificates/create'),
				itemName: 'Certificate Profile'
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
			}
		}
	};
}

export function endEntityResolutionFormOptions(): Pick<
	FormOptions,
	'fieldConfigs' | 'conditionsMap'
> {
	return {
		fieldConfigs: {
			autoResetGeneratedEndEntity: {
				label: 'Auto-reset GENERATED End Entity'
			}
		},
		conditionsMap: {
			loginIdParts: conditions.anyVisible(
				conditions.showWhen('loginIdScheme', 'DN_COMBO'),
				conditions.showWhen('loginIdScheme', 'DN_PART')
			),
			loginIdFixed: conditions.showWhen('loginIdScheme', 'FIXED'),
			loginIdRandomLength: conditions.showWhen('loginIdScheme', 'RANDOM'),
			autoResetGeneratedEndEntity: conditions.all(
				conditions.showWhen('endEntityRequired', true),
				conditions.setValueWhen('endEntityRequired', false, false)
			)
		}
	};
}

export function serverKeyGenerationFormOptions(): Pick<
	FormOptions,
	'labelMap' | 'conditionsMap'
> {
	return {
		labelMap: {
			allowKeygen: 'Enable Server Key Generation'
		},
		conditionsMap: {
			keyType: conditions.all(
				conditions.showWhen('allowKeygen', true),
				conditions.requireWhen('allowKeygen', true)
			)
		}
	};
}

export function trustedRAFormOptions(): Pick<
	FormOptions,
	'fieldConfigs' | 'queryFields'
> {
	const queryField: QueryFieldConfig = {
		method: getEndEntityList,
		requestSchema: GetEndEntityListRequestSchema,
		listItemSchema: EndEntitySchema,
		valueField: 'id',
		labelField: 'displayName',
		displayFields: ['id', 'displayName', 'loginId', 'status'],
		searchFields: ['id', 'displayName', 'loginId'],
		pageSize: 10,
		createUrl: resolve('endentities/create'),
		itemName: 'End Entity'
	};

	return {
		fieldConfigs: {
			trustedRaEndEntityIds: {
				label: 'Trusted RA End Entities',
				description:
					'End Entities authorized to act as Registration Authorities for this protocol configuration. When none are selected, no End Entity is authorized as an RA.'
			}
		},
		queryFields: {
			trustedRaEndEntityIds: queryField
		}
	};
}

export function trustedVendorCAFormOptions(): Pick<
	FormOptions,
	'fieldConfigs' | 'queryFields' | 'conditionsMap'
> {
	const vendorCACondition = conditions.showWhen(
		'trustedVendorCertificateAuthorityIds',
		(ids: unknown) => Array.isArray(ids) && ids.length > 0
	);

	return {
		fieldConfigs: {
			trustedVendorCertificateAuthorityIds: {
				label: 'Trusted Vendor CAs',
				description: 'Trust device certificates from these CAs.'
			},
			checkVendorCertificateRevocation: {
				label: 'Check Vendor Certificate Revocation',
				description: 'Check revocation status for vendor certificates.',
				indented: true
			},
			allowVendorCertificateWithoutRevocationCheck: {
				label: 'Allow Unavailable Revocation Status',
				description:
					'Allow vendor certificates when revocation status is unavailable.',
				indented: true
			}
		},
		conditionsMap: {
			checkVendorCertificateRevocation: vendorCACondition,
			allowVendorCertificateWithoutRevocationCheck: conditions.all(
				vendorCACondition,
				conditions.showWhen('checkVendorCertificateRevocation', true)
			)
		},
		queryFields: {
			trustedVendorCertificateAuthorityIds: {
				method: getCertificateAuthorityList,
				requestSchema: GetCertificateAuthorityListRequestSchema,
				listItemSchema: CertificateAuthoritySchema,
				valueField: 'id',
				labelField: 'name',
				displayFields: ['id', 'name', 'description', 'status'],
				searchFields: ['id', 'name'],
				filters: [equalsFilter('status', CertificateAuthorityStatus.EXTERNAL)],
				pageSize: 10,
				createUrl: resolve('certificate-authorities/import'),
				itemName: 'Imported CA'
			}
		}
	};
}
