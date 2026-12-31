<script lang="ts">
	import CloneableForm from '#lib/components/form/CloneableForm.svelte';
	import KeyStorageConfigForm from '#lib/components/forms/KeyStorageConfigForm.svelte';
	import { getKeyStorageConfig } from '#proto/otpki/public/issuance/key_storage_config/v1/key_storage_config-KeyStorageConfigService_connectquery';
</script>

<CloneableForm
	form={KeyStorageConfigForm}
	getMethod={getKeyStorageConfig}
	dataExtractor={(res) => res.config}
	entityName="key storage config"
/>
