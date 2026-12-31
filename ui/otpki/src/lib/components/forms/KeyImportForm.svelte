<script lang="ts">
	import BaseForm from '#lib/components/form/BaseForm.svelte';
	import { pluginRegistry } from '#lib/plugins/compiled';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import { importKeyFormSchema } from '#lib/types/schemas/keyFormSchema';
	import { conditions } from '#lib/utils/form-conditions';
	import { KeySchema } from '#proto/otpki/common/core/key/v1/key_pb';
	import { KeyStorageConfigSchema } from '#proto/otpki/common/core/key_storage_config/v1/key_storage_config_pb';
	import { CreateKeyRequestSchema } from '#proto/otpki/public/issuance/key/v1/key_pb';
	import { createKey } from '#proto/otpki/public/issuance/key/v1/key-KeyService_connectquery';
	import { GetKeyStorageConfigListRequestSchema } from '#proto/otpki/public/issuance/key_storage_config/v1/key_storage_config_pb';
	import { getKeyStorageConfigList } from '#proto/otpki/public/issuance/key_storage_config/v1/key_storage_config-KeyStorageConfigService_connectquery';
	import { resolve } from '$app/paths';

	setHeaderTitle('Import Key');

	const pluginOptions = pluginRegistry.keyDrivers.mergedImportOptions();

	const fieldOptions = {
		schema: KeySchema,
		exclude: ['keyType'],
		fieldGroups: [
			{
				id: 'basic',
				label: 'Basic Settings',
				description: 'Key identification',
				fields: ['name', 'description'],
				collapsible: false
			},
			{
				id: 'storage',
				label: 'Key Storage',
				description: 'Select the key storage configuration to import into',
				fields: ['keyStorageConfigId'],
				collapsible: false
			}
		],
		labelMap: {
			keyStorageConfigId: 'Key Storage Config',
			keyConfigData: 'Import Key Configuration',
			keyDriverType: 'Key Driver Type',
			...pluginOptions.labelMap
		},
		fieldConfigs: {
			keyConfigData: {
				description:
					'Configuration for importing the key based on the selected storage driver.'
			},
			...pluginOptions.fieldConfigs
		},
		queryFields: {
			keyStorageConfigId: {
				method: getKeyStorageConfigList,
				requestSchema: GetKeyStorageConfigListRequestSchema,
				listItemSchema: KeyStorageConfigSchema,
				valueField: 'id',
				labelField: 'name',
				displayFields: ['id', 'name', 'keyDriverType'],
				searchFields: ['id', 'name'],
				pageSize: 10,
				createUrl: resolve('keys/keystorageconfig/create'),
				itemName: 'Key Storage Config'
			},
			...pluginOptions.queryFields
		},
		conditionsMap: {
			// Plugin-scoped conditions dispatch on keyDriverType; the
			// entity's own keyDriverType defaulting wins that path
			...pluginOptions.conditionsMap,
			keyDriverType: conditions.anyOr(
				conditions.set({ visible: false }),
				conditions.applyForeignDefaults({
					sourceField: 'keyStorageConfigId',
					defaultValueField: 'keyDriverType',
					modifiableField: '!name'
				})
			)
		},
		anyFields: {
			keyConfigData: (formData: Record<string, unknown>) =>
				pluginRegistry.keyDrivers.importSchemas(formData.keyDriverType)
		},
		fileUploadFields: pluginOptions.fileUploadFields
	};

	const invalidateQueries = {
		create: ['GetKeyList', 'SendKeyDriverMessage']
	};
</script>

<BaseForm
	mode="create"
	entityName="Key"
	entityNameShort="Key"
	listRoute="/keys/keys"
	formFieldSchema={KeySchema}
	zodSchema={importKeyFormSchema}
	createMethod={createKey}
	createRequestSchema={CreateKeyRequestSchema}
	titles={{ create: 'Import Key' }}
	{fieldOptions}
	{invalidateQueries}
	descriptions={{ create: 'Import an existing key from external storage.' }}
	submitLabels={{ create: 'Import Key' }}
/>
