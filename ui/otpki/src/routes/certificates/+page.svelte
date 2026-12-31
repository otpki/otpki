<script lang="ts">
	import { create } from '@bufbuild/protobuf';

	import EnumBadge from '#lib/components/badges/EnumBadge.svelte';
	import DataPanel from '#lib/components/panel/DataPanel.svelte';
	import PkiTree from '#lib/components/pki/PKITree.svelte';
	import ActionsMenu from '#lib/components/table/ActionsMenu.svelte';
	import QueryDataTable from '#lib/components/table/QueryDataTable.svelte';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type { TableView } from '#lib/types/components/table.svelte';
	import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';
	import {
		type Certificate,
		CertificateSchema,
		IssuingProtocol
	} from '#proto/otpki/common/core/certificate/v1/certificate_pb';
	import {
		type Filter,
		FilterOperator,
		FilterSchema
	} from '#proto/otpki/pgprotopaginate/v1/query_pb';
	import { GetCertificateListRequestSchema } from '#proto/otpki/public/issuance/certificate/v1/certificate_pb';
	import { getCertificateList } from '#proto/otpki/public/issuance/certificate/v1/certificate-CertificateService_connectquery';

	import Actions from './actions.svelte';

	setHeaderTitle('Certificates');

	const auth = getAuthContext();
	const canSnapshot = $derived(
		auth.can(Resource.CERTIFICATE, Action.READ) ||
			auth.can(Resource.CERTIFICATE, Action.CREATE)
	);

	let snapshotSelected = $state<(() => void) | undefined>(undefined);
	let snapshotAll = $state<(() => void) | undefined>(undefined);

	let selectedCertificate = $state<Certificate | null>(null);
	let isPanelOpen = $derived(selectedCertificate !== null);

	// Toggle hide/show revoked certs (shown by default)
	let hideRevoked = $state(false);
	const baseFilters = $derived<Filter[]>(
		hideRevoked
			? [
					create(FilterSchema, {
						column: 'revocation_metadata',
						operator: FilterOperator.IS_EMPTY,
						values: []
					})
				]
			: []
	);

	const handleRowClick = (cert: Certificate) => {
		selectedCertificate = cert;
		isPanelOpen = true;
	};

	const columnOptions = {
		exclude: [
			'providerMetadata',
			'certificateChain',
			'fingerprintSha256',
			'authorityMetadata',
			'notBefore',
			'createdAt',
			'updatedAt'
		],
		hide: ['id', 'displayName', 'providerId'],
		compoundKeys: { nameKey: 'displayName', header: 'Certificate' },
		customRenderers: {
			issuanceMetadata: (value: unknown) => {
				const meta = value as { protocolUsed?: number } | undefined;
				if (!meta || meta.protocolUsed == null) {
					return '-';
				}
				const enumName = IssuingProtocol[meta.protocolUsed];
				return {
					component: EnumBadge,
					props: { name: enumName, value: meta.protocolUsed }
				};
			},
			revocationMetadata: (value: unknown) => {
				const meta = value as { revocationReason?: string } | undefined;
				return meta?.revocationReason
					? `Revoked: ${meta.revocationReason}`
					: 'Active';
			}
		},
		positions: {
			__compound__: 0,
			subjectDisplay: 1,
			issuerDisplay: 2,
			serialDisplay: 3,
			notAfter: 4,
			issuanceMetadata: 5,
			revocationMetadata: 6
		},
		labelMap: {
			subjectDisplay: 'Subject',
			issuerDisplay: 'Issuer',
			serialDisplay: 'Serial',
			notAfter: 'Expires',
			issuanceMetadata: 'Protocol',
			revocationMetadata: 'Status'
		}
	};
</script>

{#snippet certificateHeaderActions(view: TableView)}
	<ActionsMenu
		items={[
			{
				label: hideRevoked ? 'Show Revoked' : 'Hide Revoked',
				onclick: () => (hideRevoked = !hideRevoked)
			},
			...(canSnapshot
				? [
						{
							label: 'Snapshot All',
							onclick: () => snapshotAll?.()
						}
					]
				: [])
		]}
	/>
	<Actions {view} bind:snapshotSelected bind:snapshotAll />
{/snippet}

<div class="flex h-full flex-col">
	<DataPanel
		bind:isOpen={isPanelOpen}
		class="min-h-0 flex-1"
		collapsible={true}
	>
		<QueryDataTable
			tableId="certificates-list"
			selectable
			method={getCertificateList}
			requestSchema={GetCertificateListRequestSchema}
			listItemSchema={CertificateSchema}
			{columnOptions}
			{baseFilters}
			actions={Actions}
			onRowClick={handleRowClick}
			headerActions={certificateHeaderActions}
			selectionActions={snapshotSelected
				? [{ label: 'Snapshot Selected', onclick: snapshotSelected }]
				: []}
		></QueryDataTable>

		{#snippet panel()}
			{#if selectedCertificate}
				<PkiTree certificate={selectedCertificate} />
			{/if}
		{/snippet}
	</DataPanel>
</div>
