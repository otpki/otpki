<script lang="ts">
	import QueryDataTable from '#lib/components/table/QueryDataTable.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import { CustomExtKeyUsageSchema } from '#proto/otpki/common/core/extended_key_usage/v1/extended_key_usage_pb';
	import { GetCustomExtKeyUsageListRequestSchema } from '#proto/otpki/public/issuance/extended_key_usage/v1/extended_key_usage_pb';
	import { getCustomExtKeyUsageList } from '#proto/otpki/public/issuance/extended_key_usage/v1/extended_key_usage-ExtendedKeyUsageService_connectquery';

	import CustomEkuActions from './actions.svelte';

	setHeaderTitle('Extended Key Usages');

	let snapshotSelected = $state<(() => void) | undefined>(undefined);

	const ekuColumnOptions = {
		hide: ['updatedAt'],
		compoundKeys: { nameKey: 'name' }
	};
</script>

<QueryDataTable
	tableId="custom-ekus-list"
	selectable
	method={getCustomExtKeyUsageList}
	requestSchema={GetCustomExtKeyUsageListRequestSchema}
	listItemSchema={CustomExtKeyUsageSchema}
	columnOptions={ekuColumnOptions}
	actions={CustomEkuActions}
	selectionActions={snapshotSelected
		? [{ label: 'Snapshot Selected', onclick: snapshotSelected }]
		: []}
>
	{#snippet headerActions(view)}
		<CustomEkuActions {view} bind:snapshotSelected />
	{/snippet}
</QueryDataTable>
