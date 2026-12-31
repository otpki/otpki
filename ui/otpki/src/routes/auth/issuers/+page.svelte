<script lang="ts">
	import { PlusIcon } from '@lucide/svelte';

	import Button from '#lib/components/shadcn/ui/button/button.svelte';
	import QueryDataTable from '#lib/components/table/QueryDataTable.svelte';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type { ColumnOptions } from '#lib/types/components/table.svelte';
	import {
		Action,
		ClientCertificateIssuerSchema,
		Resource
	} from '#proto/otpki/common/auth/v1/auth_pb';
	import { GetIssuerListRequestSchema } from '#proto/otpki/public/auth/client_cert/v1/client_cert_pb';
	import { getIssuerList } from '#proto/otpki/public/auth/client_cert/v1/client_cert-ClientCertificateService_connectquery';

	import Actions from './actions.svelte';
	import CreateIssuerDialog from './create-issuer-dialog.svelte';

	const auth = getAuthContext();

	setHeaderTitle('Client Certificate Issuers');

	let createOpen = $state(false);

	const columnOptions: ColumnOptions = {
		hide: ['certificatePem'],
		compoundKeys: { nameKey: 'name' },
		positions: {
			name: 1,
			notAfter: 2,
			id: 3
		}
	};
</script>

<QueryDataTable
	tableId="auth-issuers-list"
	method={getIssuerList}
	requestSchema={GetIssuerListRequestSchema}
	listItemSchema={ClientCertificateIssuerSchema}
	{columnOptions}
	actions={Actions}
>
	{#snippet headerActions()}
		{#if auth.can(Resource.USER_CLIENT_CERTIFICATE, Action.CREATE)}
			<Button onclick={() => (createOpen = true)}>
				<PlusIcon class="mr-2 size-4" />
				Create Issuer
			</Button>
		{/if}
	{/snippet}
</QueryDataTable>

<CreateIssuerDialog bind:open={createOpen} />
