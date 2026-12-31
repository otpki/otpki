<script lang="ts">
	import { Layers2 } from '@lucide/svelte';

	import DataPanel from '#lib/components/panel/DataPanel.svelte';
	import CAViewer from '#lib/components/pki/CAViewer.svelte';
	import QueryDataTable from '#lib/components/table/QueryDataTable.svelte';
	import IconTaggedText from '#lib/components/tagged/IconTaggedText.svelte';
	import { pluginRegistry } from '#lib/plugins/compiled';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type { ColumnOptions } from '#lib/types/components/table.svelte';
	import {
		type CertificateAuthority,
		CertificateAuthorityIssuer,
		CertificateAuthoritySchema,
		CertificateAuthorityStatus
	} from '#proto/otpki/common/core/certificate_authority/v1/certificate_authority_pb';
	import { GetCertificateAuthorityListRequestSchema } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority_pb';
	import { getCertificateAuthorityList } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority-CertificateAuthorityService_connectquery';
	import { GetCertificateProfileListRequestSchema } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile_pb';
	import { getCertificateProfileList } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile-CertificateProfileService_connectquery';
	import { GetKeyListRequestSchema } from '#proto/otpki/public/issuance/key/v1/key_pb';
	import { getKeyList } from '#proto/otpki/public/issuance/key/v1/key-KeyService_connectquery';
	import { resolve } from '$app/paths';

	import Actions from './actions.svelte';

	setHeaderTitle('Certificate Authorities');

	let snapshotSelected = $state<(() => void) | undefined>(undefined);

	let selectedCa = $state<CertificateAuthority | null>(null);
	let isPanelOpen = $state(false);

	const handleRowClick = (ca: CertificateAuthority) => {
		selectedCa = ca;
		isPanelOpen = true;
	};

	const formatEnumName = (value: unknown): string => {
		const s = String(value ?? '');
		const last = s.split('_').pop() ?? s;
		return last
			.toLowerCase()
			.replace(/-/g, ' ')
			.replace(/\b\w/g, (c) => c.toUpperCase());
	};

	const columnOptions: ColumnOptions = {
		hide: ['description'],
		exclude: [
			'id',
			'rolloverKeyId',
			'rolloverAlternativeKeyId',
			'ephemeralEndEntity',
			'ephemeralCertificate',
			'leaveEndEntityUnfinished',
			'rejectKeyReuse',
			'enforceUniquePublicKeys',
			'addEditEndEntityApprovalProfileId',
			'revocationApprovalProfileId',
			'caActivationApprovalProfileId',
			'publisherIds',
			'revocationReason',
			'revokedAt',
			'certificateChain',
			'renewedCertificates',
			'rolloverCertificateChain',
			'linkCertificates',
			'providerConfig'
		],
		compoundKeys: { nameKey: 'name' },
		labelMap: {
			keyId: 'Key',
			alternativeKeyId: 'Alternative Key',
			issuerCertificateAuthorityId: 'Parent CA',
			certificateProfileId: 'Certificate Profile',
			providerId: 'Provider',
			createdAt: 'Created',
			updatedAt: 'Updated'
		},
		customRenderers: {
			name: (value: unknown, row: unknown) => {
				const record = row as Record<string, unknown>;
				if (record.alternativeKeyId) {
					return {
						component: IconTaggedText,
						props: {
							icon: Layers2,
							text: value,
							iconProps: { size: 16 }
						}
					};
				}
				return value as string;
			},
			status: (value: unknown) =>
				formatEnumName(CertificateAuthorityStatus[Number(value)]),
			issuer: (value: unknown) =>
				formatEnumName(CertificateAuthorityIssuer[Number(value)]),
			providerId: (value: unknown) =>
				pluginRegistry.certificateAuthorityProviders.labelFor(value)
		},
		foreignKeys: {
			keyId: {
				path: resolve('keys/keys'),
				searchField: 'id',
				displayField: 'name',
				method: getKeyList,
				requestSchema: GetKeyListRequestSchema
			},
			alternativeKeyId: {
				path: resolve('keys/keys'),
				searchField: 'id',
				displayField: 'name',
				method: getKeyList,
				requestSchema: GetKeyListRequestSchema
			},
			issuerCertificateAuthorityId: {
				path: resolve('certificate-authorities'),
				searchField: 'id',
				displayField: 'name',
				method: getCertificateAuthorityList,
				requestSchema: GetCertificateAuthorityListRequestSchema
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
			tableId="cas-list"
			selectable
			method={getCertificateAuthorityList}
			requestSchema={GetCertificateAuthorityListRequestSchema}
			listItemSchema={CertificateAuthoritySchema}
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
			{#if selectedCa}
				<CAViewer
					certificateAuthority={selectedCa}
					onCASelection={(caID) => {
						window.location.href = `${resolve('certificate-authorities')}?col=id&op=EQUALS&val=${encodeURIComponent(caID.toString())}`;
					}}
				/>
			{/if}
		{/snippet}
	</DataPanel>
</div>
