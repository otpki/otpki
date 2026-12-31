<script lang="ts">
	import BaseForm from '#lib/components/form/BaseForm.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type { FormOptions } from '#lib/types/components/form.svelte';
	import { createCustomExtensionFormSchema } from '#lib/types/schemas/extensionFormSchema';
	import { CustomCertificateExtensionSchema } from '#proto/otpki/common/core/certificate_extension/v1/certificate_extension_pb';
	import {
		CreateCustomCertificateExtensionRequestSchema,
		UpdateCustomCertificateExtensionRequestSchema
	} from '#proto/otpki/public/issuance/certificate_extension/v1/certificate_extension_pb';
	import {
		createCustomCertificateExtension,
		getCustomCertificateExtension,
		updateCustomCertificateExtension
	} from '#proto/otpki/public/issuance/certificate_extension/v1/certificate_extension-CertificateExtensionService_connectquery';

	interface Props {
		mode: 'create' | 'update';
	}

	let { mode }: Props = $props();

	setHeaderTitle('Certificate Extensions');

	const fieldOptions: FormOptions = {
		shownOptionalFields: ['*'],
		fieldOrder: ['name', 'oid', 'valueEncoding', 'value', 'description'],
		showDescriptions: true
	};

	const invalidateQueries = {
		create: ['GetCustomCertificateExtensionList'],
		update: [
			'GetCustomCertificateExtensionList',
			'GetCustomCertificateExtension'
		]
	};
</script>

<BaseForm
	{mode}
	entityName="Certificate Extension"
	entityNameShort="Extension"
	listRoute="/extensions/ext"
	formFieldSchema={CustomCertificateExtensionSchema}
	zodSchema={createCustomExtensionFormSchema}
	createMethod={createCustomCertificateExtension}
	createRequestSchema={CreateCustomCertificateExtensionRequestSchema}
	updateMethod={updateCustomCertificateExtension}
	updateRequestSchema={UpdateCustomCertificateExtensionRequestSchema}
	getMethod={getCustomCertificateExtension}
	dataExtractor={(res) => res.extension}
	{fieldOptions}
	{invalidateQueries}
	descriptions={{
		create: 'Create a certificate extension to include in issued certificates',
		update: 'Update the certificate extension settings'
	}}
/>
