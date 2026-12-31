<script lang="ts">
	import QueryDataTable from '#lib/components/table/QueryDataTable.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type { ColumnOptions } from '#lib/types/components/table.svelte';
	import { RoleSchema } from '#proto/otpki/common/auth/v1/auth_pb';
	import { GetRoleListRequestSchema } from '#proto/otpki/public/auth/role/v1/role_pb';
	import { getRoleList } from '#proto/otpki/public/auth/role/v1/role-RoleService_connectquery';

	import Actions from './actions.svelte';

	setHeaderTitle('Roles');

	let snapshotSelected = $state<(() => void) | undefined>(undefined);

	const columnOptions: ColumnOptions = {
		hide: ['updatedAt'],
		compoundKeys: { nameKey: 'name' },
		positions: {
			description: 2,
			systemRole: 3,
			createdAt: 4
		}
	};
</script>

<QueryDataTable
	tableId="auth-roles-list"
	selectable
	method={getRoleList}
	requestSchema={GetRoleListRequestSchema}
	listItemSchema={RoleSchema}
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
