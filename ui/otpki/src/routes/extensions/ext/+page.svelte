<script lang="ts">
	import QueryDataTable from '#lib/components/table/QueryDataTable.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import {
		CertificateExtensionValueEncoding,
		CustomCertificateExtensionSchema
	} from '#proto/otpki/common/core/certificate_extension/v1/certificate_extension_pb';
	import { GetCustomCertificateExtensionListRequestSchema } from '#proto/otpki/public/issuance/certificate_extension/v1/certificate_extension_pb';
	import { getCustomCertificateExtensionList } from '#proto/otpki/public/issuance/certificate_extension/v1/certificate_extension-CertificateExtensionService_connectquery';

	import CustomExtensionActions from './actions.svelte';

	setHeaderTitle('Certificate Extensions');

	let snapshotSelected = $state<(() => void) | undefined>(undefined);

	const extensionColumnOptions = {
		hide: ['updatedAt', 'value'],
		compoundKeys: { nameKey: 'name' },
		customRenderers: {
			critical: (value: unknown) => {
				const isCritical = value as boolean;
				return isCritical ? 'Critical' : 'Non-Critical';
			},
			required: (value: unknown) => {
				const isRequired = value as boolean;
				return isRequired ? 'Required' : 'Not Required';
			},
			dynamic: (value: unknown) => {
				const isDynamic = value as boolean;
				return isDynamic ? 'Dynamic' : 'Not Dynamic';
			},
			valueEncoding: (value: unknown) => {
				const encoding =
					CertificateExtensionValueEncoding[
						value as keyof typeof CertificateExtensionValueEncoding
					];
				const encodingString = String(encoding);
				return encodingString
					.replace('CERTIFICATE_EXTENSION_VALUE_ENCODING_', '')
					.replace(/_/g, ' ')
					.toLowerCase()
					.replace(/\b\w/g, (l: string) => l.toUpperCase());
			}
		},
		positions: {
			id: 0,
			oid: 1,
			name: 2,
			description: 3,
			critical: 4,
			required: 5,
			dynamic: 6,
			valueEncoding: 7,
			createdAt: 8
		}
	};
</script>

<QueryDataTable
	tableId="custom-extensions-list"
	selectable
	method={getCustomCertificateExtensionList}
	requestSchema={GetCustomCertificateExtensionListRequestSchema}
	listItemSchema={CustomCertificateExtensionSchema}
	columnOptions={extensionColumnOptions}
	actions={CustomExtensionActions}
	selectionActions={snapshotSelected
		? [{ label: 'Snapshot Selected', onclick: snapshotSelected }]
		: []}
>
	{#snippet headerActions(view)}
		<CustomExtensionActions {view} bind:snapshotSelected />
	{/snippet}
</QueryDataTable>
