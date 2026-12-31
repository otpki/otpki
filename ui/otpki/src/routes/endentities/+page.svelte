<script lang="ts">
	import EnumBadge from '#lib/components/badges/EnumBadge.svelte';
	import DataPanel from '#lib/components/panel/DataPanel.svelte';
	import EndEntityViewer from '#lib/components/pki/EndEntityViewer.svelte';
	import QueryDataTable from '#lib/components/table/QueryDataTable.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import {
		type EndEntity,
		EndEntitySchema,
		EndEntityStatus
	} from '#proto/otpki/common/core/end_entity/v1/end_entity_pb';
	import { GetCertificateAuthorityListRequestSchema } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority_pb';
	import { getCertificateAuthorityList } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority-CertificateAuthorityService_connectquery';
	import { GetCertificateProfileListRequestSchema } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile_pb';
	import { getCertificateProfileList } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile-CertificateProfileService_connectquery';
	import { GetEndEntityListRequestSchema } from '#proto/otpki/public/issuance/end_entity/v1/end_entity_pb';
	import { getEndEntityList } from '#proto/otpki/public/issuance/end_entity/v1/end_entity-EndEntityService_connectquery';
	import { GetEndEntityProfileListRequestSchema } from '#proto/otpki/public/issuance/end_entity_profile/v1/end_entity_profile_pb';
	import { getEndEntityProfileList } from '#proto/otpki/public/issuance/end_entity_profile/v1/end_entity_profile-EndEntityProfileService_connectquery';
	import { resolve } from '$app/paths';

	import Actions from './actions.svelte';

	setHeaderTitle('End Entities');

	let snapshotSelected = $state<(() => void) | undefined>(undefined);
	let selectedEndEntity = $state<EndEntity | null>(null);
	let isPanelOpen = $state(false);

	const handleRowClick = (endEntity: EndEntity) => {
		selectedEndEntity = endEntity;
		isPanelOpen = true;
	};

	const columnOptions = {
		exclude: ['password', 'passwordClear', 'providerConfig'],
		hide: [
			'description',
			'publisherIds',
			'certificateProfileId',
			'providerId',
			'validityStartTimeOffset',
			'validityStartDate',
			'validityEndTimeOffset',
			'validityEndDate'
		],
		compoundKeys: {
			nameKey: 'loginId'
		},
		labelMap: {
			status: 'Enrollment Status',
			remainingRequests: 'Remaining Requests'
		},
		positions: {
			id: 1,
			loginId: 2,
			displayName: 3,
			status: 4,
			remainingRequests: 5
		},
		customRenderers: {
			status: (value: unknown) => {
				const enumVal = EndEntityStatus[value as number];
				return {
					component: EnumBadge,
					props: { name: enumVal, value }
				};
			}
		},
		foreignKeys: {
			certificateAuthorityId: {
				path: resolve('certificate-authorities'),
				searchField: 'id',
				displayField: 'name',
				method: getCertificateAuthorityList,
				requestSchema: GetCertificateAuthorityListRequestSchema
			},
			endEntityProfileId: {
				path: resolve('profiles/endentities'),
				searchField: 'id',
				displayField: 'name',
				method: getEndEntityProfileList,
				requestSchema: GetEndEntityProfileListRequestSchema
			},
			certificateProfileId: {
				path: resolve('profiles/certificates'),
				searchField: 'id',
				displayField: 'name',
				method: getCertificateProfileList,
				requestSchema: GetCertificateProfileListRequestSchema
			}
		}
	};
</script>

<div class="flex h-full flex-col">
	<DataPanel
		bind:isOpen={isPanelOpen}
		class="min-h-0 flex-1"
		collapsible={true}
	>
		<QueryDataTable
			tableId="endentities-list"
			selectable
			method={getEndEntityList}
			requestSchema={GetEndEntityListRequestSchema}
			listItemSchema={EndEntitySchema}
			{columnOptions}
			actions={Actions}
			onRowClick={handleRowClick}
			selectionActions={snapshotSelected
				? [{ label: 'Snapshot Selected', onclick: snapshotSelected }]
				: []}
		>
			{#snippet headerActions(view)}
				<Actions {view} bind:snapshotSelected />
			{/snippet}
		</QueryDataTable>

		{#snippet panel()}
			{#if selectedEndEntity}
				<EndEntityViewer endEntity={selectedEndEntity} />
			{/if}
		{/snippet}
	</DataPanel>
</div>
