<script lang="ts">
	import Button from '#lib/components/shadcn/ui/button/button.svelte';
	import QueryDataTable from '#lib/components/table/QueryDataTable.svelte';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type { ColumnOptions } from '#lib/types/components/table.svelte';
	import {
		Action,
		GroupSchema,
		Resource
	} from '#proto/otpki/common/auth/v1/auth_pb';
	import { GetGroupListRequestSchema } from '#proto/otpki/public/auth/group/v1/group_pb';
	import { getGroupList } from '#proto/otpki/public/auth/group/v1/group-GroupService_connectquery';

	import Actions from './actions.svelte';

	const auth = getAuthContext();

	setHeaderTitle('Groups');

	const columnOptions: ColumnOptions = {
		hide: ['updatedAt'],
		compoundKeys: { nameKey: 'name' },
		positions: {
			description: 2,
			createdAt: 3
		}
	};
</script>

<QueryDataTable
	tableId="auth-groups-list"
	method={getGroupList}
	requestSchema={GetGroupListRequestSchema}
	listItemSchema={GroupSchema}
	{columnOptions}
	actions={Actions}
>
	{#snippet headerActions()}
		{#if auth.can(Resource.GROUP, Action.CREATE)}
			<Button href="groups/create">Create</Button>
		{/if}
	{/snippet}
</QueryDataTable>
