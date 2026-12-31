import type { PermissionObjectQueryContribution } from '#lib/plugins/registry';
import { getShortName } from '#lib/utils/formatters';
import {
	GroupSchema,
	OIDCProviderSchema,
	RoleSchema,
	UserSchema
} from '#proto/otpki/common/auth/v1/auth_pb';
import { Resource } from '#proto/otpki/common/auth/v1/auth_pb';
import {
	type Certificate,
	CertificateSchema
} from '#proto/otpki/common/core/certificate/v1/certificate_pb';
import { CertificateAuthoritySchema } from '#proto/otpki/common/core/certificate_authority/v1/certificate_authority_pb';
import { CustomCertificateExtensionSchema } from '#proto/otpki/common/core/certificate_extension/v1/certificate_extension_pb';
import { CertificateProfileSchema } from '#proto/otpki/common/core/certificate_profile/v1/certificate_profile_pb';
import { EndEntitySchema } from '#proto/otpki/common/core/end_entity/v1/end_entity_pb';
import { EndEntityProfileSchema } from '#proto/otpki/common/core/end_entity_profile/v1/end_entity_profile_pb';
import { CustomExtKeyUsageSchema } from '#proto/otpki/common/core/extended_key_usage/v1/extended_key_usage_pb';
import { KeySchema } from '#proto/otpki/common/core/key/v1/key_pb';
import { GetGroupListRequestSchema } from '#proto/otpki/public/auth/group/v1/group_pb';
import { getGroupList } from '#proto/otpki/public/auth/group/v1/group-GroupService_connectquery';
import { GetOIDCProviderListRequestSchema } from '#proto/otpki/public/auth/oidc_provider/v1/oidc_provider_pb';
import { getOIDCProviderList } from '#proto/otpki/public/auth/oidc_provider/v1/oidc_provider-OIDCProviderService_connectquery';
import { GetRoleListRequestSchema } from '#proto/otpki/public/auth/role/v1/role_pb';
import { getRoleList } from '#proto/otpki/public/auth/role/v1/role-RoleService_connectquery';
import { GetUserListRequestSchema } from '#proto/otpki/public/auth/user/v1/user_pb';
import { getUserList } from '#proto/otpki/public/auth/user/v1/user-UserService_connectquery';
import { GetCertificateListRequestSchema } from '#proto/otpki/public/issuance/certificate/v1/certificate_pb';
import { getCertificateList } from '#proto/otpki/public/issuance/certificate/v1/certificate-CertificateService_connectquery';
import { GetCertificateAuthorityListRequestSchema } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority_pb';
import { getCertificateAuthorityList } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority-CertificateAuthorityService_connectquery';
import { GetCustomCertificateExtensionListRequestSchema } from '#proto/otpki/public/issuance/certificate_extension/v1/certificate_extension_pb';
import { getCustomCertificateExtensionList } from '#proto/otpki/public/issuance/certificate_extension/v1/certificate_extension-CertificateExtensionService_connectquery';
import { GetCertificateProfileListRequestSchema } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile_pb';
import { getCertificateProfileList } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile-CertificateProfileService_connectquery';
import { GetEndEntityListRequestSchema } from '#proto/otpki/public/issuance/end_entity/v1/end_entity_pb';
import { getEndEntityList } from '#proto/otpki/public/issuance/end_entity/v1/end_entity-EndEntityService_connectquery';
import { GetEndEntityProfileListRequestSchema } from '#proto/otpki/public/issuance/end_entity_profile/v1/end_entity_profile_pb';
import { getEndEntityProfileList } from '#proto/otpki/public/issuance/end_entity_profile/v1/end_entity_profile-EndEntityProfileService_connectquery';
import { GetCustomExtKeyUsageListRequestSchema } from '#proto/otpki/public/issuance/extended_key_usage/v1/extended_key_usage_pb';
import { getCustomExtKeyUsageList } from '#proto/otpki/public/issuance/extended_key_usage/v1/extended_key_usage-ExtendedKeyUsageService_connectquery';
import { GetKeyListRequestSchema } from '#proto/otpki/public/issuance/key/v1/key_pb';
import { getKeyList } from '#proto/otpki/public/issuance/key/v1/key-KeyService_connectquery';

export const RESOURCE_QUERY_MAP: Partial<
	Record<Resource, PermissionObjectQueryContribution>
> = {
	[Resource.CERTIFICATE_AUTHORITY]: {
		method: getCertificateAuthorityList,
		requestSchema: GetCertificateAuthorityListRequestSchema,
		listItemSchema: CertificateAuthoritySchema,
		displayField: 'name'
	},
	[Resource.CERTIFICATE]: {
		method: getCertificateList,
		requestSchema: GetCertificateListRequestSchema,
		listItemSchema: CertificateSchema,
		displayField: 'id',
		getDisplayValue: (item) => getShortName(item as unknown as Certificate)
	},
	[Resource.END_ENTITY]: {
		method: getEndEntityList,
		requestSchema: GetEndEntityListRequestSchema,
		listItemSchema: EndEntitySchema,
		displayField: 'displayName'
	},
	[Resource.KEY]: {
		method: getKeyList,
		requestSchema: GetKeyListRequestSchema,
		listItemSchema: KeySchema,
		displayField: 'name'
	},
	[Resource.CERTIFICATE_EXTENSION]: {
		method: getCustomCertificateExtensionList,
		requestSchema: GetCustomCertificateExtensionListRequestSchema,
		listItemSchema: CustomCertificateExtensionSchema,
		displayField: 'name'
	},
	[Resource.EXTENDED_KEY_USAGE]: {
		method: getCustomExtKeyUsageList,
		requestSchema: GetCustomExtKeyUsageListRequestSchema,
		listItemSchema: CustomExtKeyUsageSchema,
		displayField: 'name'
	},
	[Resource.CERTIFICATE_PROFILE]: {
		method: getCertificateProfileList,
		requestSchema: GetCertificateProfileListRequestSchema,
		listItemSchema: CertificateProfileSchema,
		displayField: 'name'
	},
	[Resource.END_ENTITY_PROFILE]: {
		method: getEndEntityProfileList,
		requestSchema: GetEndEntityProfileListRequestSchema,
		listItemSchema: EndEntityProfileSchema,
		displayField: 'name'
	},
	[Resource.GROUP]: {
		method: getGroupList,
		requestSchema: GetGroupListRequestSchema,
		listItemSchema: GroupSchema,
		displayField: 'name'
	},
	[Resource.ROLE]: {
		method: getRoleList,
		requestSchema: GetRoleListRequestSchema,
		listItemSchema: RoleSchema,
		displayField: 'name'
	},
	[Resource.USER]: {
		method: getUserList,
		requestSchema: GetUserListRequestSchema,
		listItemSchema: UserSchema,
		displayField: 'username'
	},
	[Resource.OIDC_PROVIDER]: {
		method: getOIDCProviderList,
		requestSchema: GetOIDCProviderListRequestSchema,
		listItemSchema: OIDCProviderSchema,
		displayField: 'name'
	}
};
