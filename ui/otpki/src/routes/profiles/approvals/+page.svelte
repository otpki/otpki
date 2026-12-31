<script lang="ts">
	import QueryDataTable from '#lib/components/table/QueryDataTable.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type { ColumnOptions } from '#lib/types/components/table.svelte';
	import { ApprovalProfileSchema } from '#proto/otpki/common/auth/v1/auth_pb';
	import { GetApprovalProfileListRequestSchema } from '#proto/otpki/public/auth/approval_profile/v1/approval_profile_pb';
	import { getApprovalProfileList } from '#proto/otpki/public/auth/approval_profile/v1/approval_profile-ApprovalProfileService_connectquery';
	import { GetGroupListRequestSchema } from '#proto/otpki/public/auth/group/v1/group_pb';
	import { getGroupList } from '#proto/otpki/public/auth/group/v1/group-GroupService_connectquery';
	import { GetRoleListRequestSchema } from '#proto/otpki/public/auth/role/v1/role_pb';
	import { getRoleList } from '#proto/otpki/public/auth/role/v1/role-RoleService_connectquery';
	import { GetUserListRequestSchema } from '#proto/otpki/public/auth/user/v1/user_pb';
	import { getUserList } from '#proto/otpki/public/auth/user/v1/user-UserService_connectquery';
	import { resolve } from '$app/paths';

	import Actions from './actions.svelte';

	setHeaderTitle('Approval Profiles');

	let snapshotSelected = $state<(() => void) | undefined>(undefined);

	const columnOptions: ColumnOptions = {
		hide: [
			'updatedAt',
			'approverRoleIds',
			'approverGroupIds',
			'approverUserIds'
		],
		compoundKeys: { nameKey: 'name' },
		foreignKeys: {
			approverRoleIds: {
				path: resolve('auth/roles'),
				searchField: 'id',
				displayField: 'name',
				method: getRoleList,
				requestSchema: GetRoleListRequestSchema
			},
			approverGroupIds: {
				path: resolve('auth/groups'),
				searchField: 'id',
				displayField: 'name',
				method: getGroupList,
				requestSchema: GetGroupListRequestSchema
			},
			approverUserIds: {
				path: resolve('auth/users'),
				searchField: 'id',
				displayField: 'name',
				method: getUserList,
				requestSchema: GetUserListRequestSchema
			}
		}
	};
</script>

<QueryDataTable
	tableId="approval-profiles-list"
	selectable
	method={getApprovalProfileList}
	requestSchema={GetApprovalProfileListRequestSchema}
	listItemSchema={ApprovalProfileSchema}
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
