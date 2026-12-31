<script lang="ts">
	import QueryDataTable from '#lib/components/table/QueryDataTable.svelte';
	import { pluginRegistry } from '#lib/plugins/compiled';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type { ColumnOptions } from '#lib/types/components/table.svelte';
	import { PublisherSchema } from '#proto/otpki/common/core/publisher/v1/publisher_pb';
	import { GetPublisherListRequestSchema } from '#proto/otpki/public/issuance/publisher/v1/publisher_pb';
	import { getPublisherList } from '#proto/otpki/public/issuance/publisher/v1/publisher-PublisherService_connectquery';

	import Actions from './actions.svelte';

	setHeaderTitle('Publishers');

	let snapshotSelected = $state<(() => void) | undefined>(undefined);

	const columnOptions: ColumnOptions = {
		exclude: ['configData'],
		hide: ['description'],
		compoundKeys: { nameKey: 'name' },
		labelMap: {
			publisherType: 'Type'
		},
		customRenderers: {
			publisherType: (value: unknown) =>
				pluginRegistry.publishers.labelFor(String(value ?? ''))
		}
	};
</script>

<QueryDataTable
	tableId="publisher-list"
	selectable
	method={getPublisherList}
	requestSchema={GetPublisherListRequestSchema}
	listItemSchema={PublisherSchema}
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
