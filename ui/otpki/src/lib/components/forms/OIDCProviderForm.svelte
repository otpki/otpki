<script lang="ts">
	import BaseForm from '#lib/components/form/BaseForm.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type { FormOptions } from '#lib/types/components/form.svelte';
	import { oidcProviderFormSchema } from '#lib/types/schemas/authFormSchema';
	import { OIDCProviderSchema } from '#proto/otpki/common/auth/v1/auth_pb';
	import {
		CreateOIDCProviderRequestSchema,
		UpdateOIDCProviderRequestSchema
	} from '#proto/otpki/public/auth/oidc_provider/v1/oidc_provider_pb';
	import {
		createOIDCProvider,
		getOIDCProvider,
		updateOIDCProvider
	} from '#proto/otpki/public/auth/oidc_provider/v1/oidc_provider-OIDCProviderService_connectquery';

	interface Props {
		mode: 'create' | 'update';
	}

	let { mode }: Props = $props();

	setHeaderTitle('OIDC Providers');

	const fieldOptions: FormOptions = {
		showDescriptions: true,
		fieldConfigs: {
			clientSecret: {
				type: 'secret' as const
			}
		}
	};

	const invalidateQueries = {
		create: ['GetOIDCProviderList'],
		update: ['GetOIDCProviderList', 'GetOIDCProvider']
	};
</script>

<BaseForm
	{mode}
	entityName="OIDC Provider"
	entityNameShort="Provider"
	listRoute="/auth/providers"
	formFieldSchema={OIDCProviderSchema}
	zodSchema={oidcProviderFormSchema}
	createMethod={createOIDCProvider}
	createRequestSchema={CreateOIDCProviderRequestSchema}
	updateMethod={updateOIDCProvider}
	updateRequestSchema={UpdateOIDCProviderRequestSchema}
	getMethod={getOIDCProvider}
	dataExtractor={(res) => res.oidcProvider}
	{...{}}
	{fieldOptions}
	{invalidateQueries}
	descriptions={{
		create: 'Configure a new OIDC identity provider',
		update: 'Update the OIDC provider configuration'
	}}
/>
