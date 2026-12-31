<script lang="ts">
	import { toast } from 'svelte-sonner';

	import Button from '#lib/components/shadcn/ui/button/button.svelte';
	import QueryDataTable from '#lib/components/table/QueryDataTable.svelte';
	import { createMutation } from '#lib/pki-query';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type { ColumnOptions } from '#lib/types/components/table.svelte';
	import { downloadIssuerCa } from '#lib/utils/cert-download';
	import {
		Action,
		Resource,
		UserSchema
	} from '#proto/otpki/common/auth/v1/auth_pb';
	import { getIssuer } from '#proto/otpki/public/auth/client_cert/v1/client_cert-ClientCertificateService_connectquery';
	import { GetGroupListRequestSchema } from '#proto/otpki/public/auth/group/v1/group_pb';
	import { getGroupList } from '#proto/otpki/public/auth/group/v1/group-GroupService_connectquery';
	import { GetRoleListRequestSchema } from '#proto/otpki/public/auth/role/v1/role_pb';
	import { getRoleList } from '#proto/otpki/public/auth/role/v1/role-RoleService_connectquery';
	import { GetUserListRequestSchema } from '#proto/otpki/public/auth/user/v1/user_pb';
	import { getUserList } from '#proto/otpki/public/auth/user/v1/user-UserService_connectquery';
	import { resolve } from '$app/paths';

	import Actions from './actions.svelte';

	const auth = getAuthContext();

	setHeaderTitle('Users');

	const issuerMutation = createMutation(getIssuer, {
		onSuccess: (response) => downloadIssuerCa(response.issuer),
		onError: (error) => {
			toast.error('Download failed', {
				description: `Failed to load issuer CA: ${error instanceof Error ? error.message : 'Unknown error'}`
			});
		}
	});

	const downloadIssuerCA = () => issuerMutation.mutate({ id: '' });

	const columnOptions: ColumnOptions = {
		hide: ['updatedAt', 'oidcIssuer', 'oidcSubject', 'isSystemUser'],
		compoundKeys: { nameKey: 'username' },
		positions: {
			firstName: 2,
			lastName: 3,
			email: 4,
			disabled: 5,
			createdAt: 6
		},
		foreignKeys: {
			groups: {
				path: resolve('auth/groups'),
				searchField: 'id',
				displayField: 'name',
				method: getGroupList,
				requestSchema: GetGroupListRequestSchema
			},
			roles: {
				path: resolve('auth/roles'),
				searchField: 'id',
				displayField: 'name',
				method: getRoleList,
				requestSchema: GetRoleListRequestSchema
			}
		}
	};
</script>

<QueryDataTable
	tableId="auth-users-list"
	method={getUserList}
	requestSchema={GetUserListRequestSchema}
	listItemSchema={UserSchema}
	{columnOptions}
	actions={Actions}
>
	{#snippet headerActions()}
		{#if auth.can(Resource.USER_CLIENT_CERTIFICATE, Action.READ)}
			<Button
				variant="outline"
				onclick={downloadIssuerCA}
				disabled={issuerMutation.isPending}
			>
				{issuerMutation.isPending ? 'Loading...' : 'Issuer CA'}
			</Button>
		{/if}
		{#if auth.can(Resource.USER, Action.CREATE)}
			<Button href="users/create">Create</Button>
		{/if}
	{/snippet}
</QueryDataTable>
