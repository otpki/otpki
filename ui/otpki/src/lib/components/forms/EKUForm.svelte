<script lang="ts">
	import BaseForm from '#lib/components/form/BaseForm.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type { FormOptions } from '#lib/types/components/form.svelte';
	import { createCustomExtendedKeyUsageFormSchema } from '#lib/types/schemas/extensionFormSchema';
	import { CustomExtKeyUsageSchema } from '#proto/otpki/common/core/extended_key_usage/v1/extended_key_usage_pb';
	import {
		CreateCustomExtKeyUsageRequestSchema,
		UpdateCustomExtKeyUsageRequestSchema
	} from '#proto/otpki/public/issuance/extended_key_usage/v1/extended_key_usage_pb';
	import {
		createCustomExtKeyUsage,
		getCustomExtKeyUsage,
		updateCustomExtKeyUsage
	} from '#proto/otpki/public/issuance/extended_key_usage/v1/extended_key_usage-ExtendedKeyUsageService_connectquery';

	interface Props {
		mode: 'create' | 'update';
	}

	let { mode }: Props = $props();

	setHeaderTitle('Extended Key Usages');

	const fieldOptions: FormOptions = {
		// Shared
		showDescriptions: true
	};

	const invalidateQueries = {
		// Form type specific
		create: ['GetCustomExtKeyUsageList'],
		update: ['GetCustomExtKeyUsageList', 'GetCustomExtKeyUsage']
	};
</script>

<BaseForm
	{mode}
	entityName="Extended Key Usage"
	entityNameShort="EKU"
	listRoute="/extensions/eku"
	formFieldSchema={CustomExtKeyUsageSchema}
	zodSchema={createCustomExtendedKeyUsageFormSchema}
	createMethod={createCustomExtKeyUsage}
	createRequestSchema={CreateCustomExtKeyUsageRequestSchema}
	updateMethod={updateCustomExtKeyUsage}
	updateRequestSchema={UpdateCustomExtKeyUsageRequestSchema}
	getMethod={getCustomExtKeyUsage}
	dataExtractor={(res) => res.keyUsage}
	{fieldOptions}
	{invalidateQueries}
	descriptions={{
		create: 'Create a certificate EKU to include in issued certificates',
		update: 'Update the certificate EKU settings'
	}}
/>
