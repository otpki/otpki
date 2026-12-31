<script lang="ts">
	import QueryDataTable from '#lib/components/table/QueryDataTable.svelte';
	import { getSubjectDnCommonName } from '#lib/pki-query';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import { EndEntityProfileSchema } from '#proto/otpki/common/core/end_entity_profile/v1/end_entity_profile_pb';
	import { SubjectDNAttrType } from '#proto/otpki/common/x509/v1/x509_pb';
	import { GetApprovalProfileListRequestSchema } from '#proto/otpki/public/auth/approval_profile/v1/approval_profile_pb';
	import { getApprovalProfileList } from '#proto/otpki/public/auth/approval_profile/v1/approval_profile-ApprovalProfileService_connectquery';
	import { GetCertificateAuthorityListRequestSchema } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority_pb';
	import { getCertificateAuthorityList } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority-CertificateAuthorityService_connectquery';
	import { GetCertificateProfileListRequestSchema } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile_pb';
	import { getCertificateProfileList } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile-CertificateProfileService_connectquery';
	import { GetEndEntityProfileListRequestSchema } from '#proto/otpki/public/issuance/end_entity_profile/v1/end_entity_profile_pb';
	import { getEndEntityProfileList } from '#proto/otpki/public/issuance/end_entity_profile/v1/end_entity_profile-EndEntityProfileService_connectquery';
	import { resolve } from '$app/paths';

	import Actions from './actions.svelte';

	setHeaderTitle('End Entity Profiles');

	let snapshotSelected = $state<(() => void) | undefined>(undefined);

	const columnOptions = {
		hide: ['updatedAt'],
		compoundKeys: { nameKey: 'name' },
		labelMap: {
			allowedRequests: 'Allowed Requests'
		},
		customRenderers: {
			subjectDnAttributes: (value: unknown) => {
				return `CN=${getSubjectDnCommonName(value as { attributeType: SubjectDNAttrType; attributeValue: string }[]) || ''}`;
			}
		},
		positions: {
			id: 0,
			name: 1,
			description: 2,
			allowedRequests: 3,
			createdAt: 4
		},
		foreignKeys: {
			defaultCertificateAuthorityId: {
				path: resolve('certificate-authorities'),
				searchField: 'id',
				displayField: 'name',
				method: getCertificateAuthorityList,
				requestSchema: GetCertificateAuthorityListRequestSchema
			},
			availableCertificateAuthorityIds: {
				path: resolve('certificate-authorities'),
				searchField: 'id',
				displayField: 'name',
				method: getCertificateAuthorityList,
				requestSchema: GetCertificateAuthorityListRequestSchema
			},
			defaultCertificateProfileId: {
				path: resolve('profiles/certificates'),
				searchField: 'id',
				displayField: 'name',
				method: getCertificateProfileList,
				requestSchema: GetCertificateProfileListRequestSchema
			},
			availableCertificateProfileIds: {
				path: resolve('profiles/certificates'),
				searchField: 'id',
				displayField: 'name',
				method: getCertificateProfileList,
				requestSchema: GetCertificateProfileListRequestSchema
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
	tableId="ee-profiles-list"
	selectable
	method={getEndEntityProfileList}
	requestSchema={GetEndEntityProfileListRequestSchema}
	listItemSchema={EndEntityProfileSchema}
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
