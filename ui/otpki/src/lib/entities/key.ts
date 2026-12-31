import { pluginRegistry } from '#lib/plugins/compiled';
import { keyFormSchema } from '#lib/types/schemas/keyFormSchema';
import { conditions } from '#lib/utils/form-conditions';
import { KeySchema } from '#proto/otpki/common/core/key/v1/key_pb';
import { KeyStorageConfigSchema } from '#proto/otpki/common/core/key_storage_config/v1/key_storage_config_pb';
import {
	CreateKeyRequestSchema,
	GetKeyListRequestSchema
} from '#proto/otpki/public/issuance/key/v1/key_pb';
import {
	createKey,
	getKeyList
} from '#proto/otpki/public/issuance/key/v1/key-KeyService_connectquery';
import { GetKeyStorageConfigListRequestSchema } from '#proto/otpki/public/issuance/key_storage_config/v1/key_storage_config_pb';
import { getKeyStorageConfigList } from '#proto/otpki/public/issuance/key_storage_config/v1/key_storage_config-KeyStorageConfigService_connectquery';
import { resolve } from '$app/paths';

import type { EntityDescriptor } from './types';

export const keyEntity: EntityDescriptor = {
	key: 'key',
	entityName: 'Key',
	entityNameShort: 'Key',
	listRoute: '/keys/keys',

	formFieldSchema: KeySchema,
	zodSchema: () => keyFormSchema,
	createMethod: createKey,
	createRequestSchema: CreateKeyRequestSchema,

	invalidateQueries: {
		create: ['GetKeyList', 'SendKeyDriverMessage']
	},

	buildFieldOptions: () => {
		const createKeyOptions = pluginRegistry.keyDrivers.mergedCreateKeyOptions();
		return {
			schema: KeySchema,
			exclude: ['keyDriverType'],
			fieldOrder: ['name', 'description', 'keyType', 'keyStorageConfigId'],
			labelMap: {
				keyType: 'Key Type',
				keyStorageConfigId: 'Key Storage Config',
				keyConfigData: 'Register Existing Key',
				...createKeyOptions.labelMap
			},
			fieldConfigs: {
				keyConfigData: {
					description:
						'Optionally register an existing token key instead of generating a new pair. When set, the selected key type is inferred from the token key.'
				},
				...createKeyOptions.fieldConfigs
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
				...createKeyOptions.queryFields
			},
			conditionsMap: {
				// Plugin-scoped conditions dispatch on keyDriverType; the
				// entity's own keyDriverType defaulting wins that path
				...createKeyOptions.conditionsMap,
				keyDriverType: conditions.anyOr(
					conditions.set({ visible: false }),
					conditions.applyForeignDefaults({
						sourceField: 'keyStorageConfigId',
						defaultValueField: 'keyDriverType'
					})
				),
				keyConfigData: (data: Record<string, unknown>) =>
					pluginRegistry.keyDrivers.createKeySchemas(data.keyDriverType)
						? {}
						: { visible: false, value: undefined }
			},
			anyFields: {
				keyConfigData: (formData: Record<string, unknown>) =>
					pluginRegistry.keyDrivers.createKeySchemas(formData.keyDriverType)
			},
			fileUploadFields: createKeyOptions.fileUploadFields
		};
	},

	list: {
		method: getKeyList,
		requestSchema: GetKeyListRequestSchema,
		listItemSchema: KeySchema,
		valueField: 'id',
		labelField: 'name',
		descriptionField: 'description'
	},

	resultId: (data) => (data as { id?: string }).id
};
