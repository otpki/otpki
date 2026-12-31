<script lang="ts">
	import Button from '#lib/components/shadcn/ui/button/button.svelte';
	import QueryDataTable from '#lib/components/table/QueryDataTable.svelte';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type { ColumnOptions } from '#lib/types/components/table.svelte';
	import {
		Action,
		OIDCProviderSchema,
		Resource
	} from '#proto/otpki/common/auth/v1/auth_pb';
	import { GetOIDCProviderListRequestSchema } from '#proto/otpki/public/auth/oidc_provider/v1/oidc_provider_pb';
	import { getOIDCProviderList } from '#proto/otpki/public/auth/oidc_provider/v1/oidc_provider-OIDCProviderService_connectquery';

	import Actions from './actions.svelte';

	const auth = getAuthContext();

	setHeaderTitle('OIDC Providers');

	const columnOptions: ColumnOptions = {
		exclude: ['clientSecret', 'platformManaged'],
		hide: [
			'updatedAt',
			'maxSkew',
			'sessionMaxInactive',
			'sessionMaxLength',
			'postLogoutUrl',
			'scopes'
		],
		compoundKeys: { nameKey: 'name' },
		positions: {
			clientId: 2,
			issuerUrl: 3,
			backchannelUrl: 4,
			redirectUrl: 5,
			createUnknownUsers: 6,
			createUnknownRoles: 7,
			createdAt: 8
		}
	};
</script>

<QueryDataTable
	tableId="auth-providers-list"
	method={getOIDCProviderList}
	requestSchema={GetOIDCProviderListRequestSchema}
	listItemSchema={OIDCProviderSchema}
	{columnOptions}
	actions={Actions}
>
	{#snippet headerActions()}
		{#if auth.can(Resource.OIDC_PROVIDER, Action.CREATE)}
			<Button href="providers/create">Create</Button>
		{/if}
	{/snippet}
</QueryDataTable>
