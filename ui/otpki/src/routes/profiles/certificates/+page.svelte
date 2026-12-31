<script lang="ts">
	import { type Timestamp, timestampDate } from '@bufbuild/protobuf/wkt';

	import QueryDataTable from '#lib/components/table/QueryDataTable.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import { noExpirationTime } from '#lib/utils/formatters';
	import { parseProtoDuration } from '#lib/utils/protobuf-columns';
	import { CertificateProfileSchema } from '#proto/otpki/common/core/certificate_profile/v1/certificate_profile_pb';
	import { GetApprovalProfileListRequestSchema } from '#proto/otpki/public/auth/approval_profile/v1/approval_profile_pb';
	import { getApprovalProfileList } from '#proto/otpki/public/auth/approval_profile/v1/approval_profile-ApprovalProfileService_connectquery';
	import { GetCertificateAuthorityListRequestSchema } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority_pb';
	import { getCertificateAuthorityList } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority-CertificateAuthorityService_connectquery';
	import { GetCustomCertificateExtensionListRequestSchema } from '#proto/otpki/public/issuance/certificate_extension/v1/certificate_extension_pb';
	import { getCustomCertificateExtensionList } from '#proto/otpki/public/issuance/certificate_extension/v1/certificate_extension-CertificateExtensionService_connectquery';
	import { GetCertificateProfileListRequestSchema } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile_pb';
	import { getCertificateProfileList } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile-CertificateProfileService_connectquery';
	import { GetCustomExtKeyUsageListRequestSchema } from '#proto/otpki/public/issuance/extended_key_usage/v1/extended_key_usage_pb';
	import { getCustomExtKeyUsageList } from '#proto/otpki/public/issuance/extended_key_usage/v1/extended_key_usage-ExtendedKeyUsageService_connectquery';
	import { resolve } from '$app/paths';

	import Actions from './actions.svelte';

	setHeaderTitle('Certificate Profiles');

	let snapshotSelected = $state<(() => void) | undefined>(undefined);

	const columnOptions = {
		hide: ['updatedAt'],
		compoundKeys: { nameKey: 'name' },
		customRenderers: {
			validityDuration: (value: unknown, row: unknown) => {
				const validityEndDate = (row as { validityEndDate?: Timestamp })
					?.validityEndDate;
				if (
					validityEndDate &&
					timestampDate(validityEndDate).getTime() === noExpirationTime
				) {
					return 'No Expiration';
				}
				return parseProtoDuration(value);
			}
		},
		foreignKeys: {
			customExtKeyUsages: {
				path: resolve('extensions/eku'),
				searchField: 'id',
				displayField: 'name',
				method: getCustomExtKeyUsageList,
				requestSchema: GetCustomExtKeyUsageListRequestSchema
			},
			customCertificateExts: {
				path: resolve('extensions/ext'),
				searchField: 'id',
				displayField: 'name',
				method: getCustomCertificateExtensionList,
				requestSchema: GetCustomCertificateExtensionListRequestSchema
			},
			availableCertificateAuthorities: {
				path: resolve('certificate-authorities'),
				searchField: 'id',
				displayField: 'name',
				method: getCertificateAuthorityList,
				requestSchema: GetCertificateAuthorityListRequestSchema
			},
			approvalProfileId: {
				path: resolve('profiles/approvals'),
				searchField: 'id',
				displayField: 'name',
				method: getApprovalProfileList,
				requestSchema: GetApprovalProfileListRequestSchema
			}
		}
	};
</script>

<QueryDataTable
	tableId="cert-profiles-list"
	selectable
	method={getCertificateProfileList}
	requestSchema={GetCertificateProfileListRequestSchema}
	listItemSchema={CertificateProfileSchema}
	{columnOptions}
	actions={Actions}
	selectionActions={snapshotSelected
		? [{ label: 'Snapshot Selected', onclick: snapshotSelected }]
		: []}
>
	{#snippet headerActions(view)}
		<Actions {view} bind:snapshotSelected />
	{/snippet}
</QueryDataTable>
