import type { Message } from '@bufbuild/protobuf';

import { pluginRegistry } from '#lib/plugins/compiled';
import { keyStorageConfigFormSchema } from '#lib/types/schemas/keyStorageConfigFormSchema';
import { conditions } from '#lib/utils/form-conditions';
import { KeySchema } from '#proto/otpki/common/core/key/v1/key_pb';
import { KeyStorageConfigSchema } from '#proto/otpki/common/core/key_storage_config/v1/key_storage_config_pb';
import { GetKeyListRequestSchema } from '#proto/otpki/public/issuance/key/v1/key_pb';
import { getKeyList } from '#proto/otpki/public/issuance/key/v1/key-KeyService_connectquery';
import {
	CreateKeyStorageConfigRequestSchema,
	GetKeyStorageConfigListRequestSchema,
	UpdateKeyStorageConfigRequestSchema
} from '#proto/otpki/public/issuance/key_storage_config/v1/key_storage_config_pb';
import {
	createKeyStorageConfig,
	getKeyStorageConfig,
	getKeyStorageConfigList,
	updateKeyStorageConfig
} from '#proto/otpki/public/issuance/key_storage_config/v1/key_storage_config-KeyStorageConfigService_connectquery';
import { resolve } from '$app/paths';

import type { EntityDescriptor } from './types';

export const keyStorageConfigEntity: EntityDescriptor = {
	key: 'keyStorageConfig',
	entityName: 'Key Storage Config',
	entityNameShort: 'Key Storage Config',
	listRoute: '/keys/keystorageconfig',
	editRoute: (id) => resolve('/keys/keystorageconfig/[id]/edit', { id }),

	formFieldSchema: KeyStorageConfigSchema,
	zodSchema: () => keyStorageConfigFormSchema,

	createMethod: createKeyStorageConfig,
	createRequestSchema: CreateKeyStorageConfigRequestSchema,
	updateMethod: updateKeyStorageConfig,
	updateRequestSchema: UpdateKeyStorageConfigRequestSchema,
	getMethod: getKeyStorageConfig,

	dataExtractor: (res) => (res as { config: Message }).config,
	transformFormData: (formData: Record<string, unknown>) => {
		const d = (formData.data ?? formData) as Record<string, unknown>;
		return {
			config: {
				...d
			}
		};
	},

	invalidateQueries: {
		create: ['GetKeyStorageConfigList'],
		update: ['GetKeyStorageConfigList', 'GetKeyStorageConfig']
	},

	buildFieldOptions: () => ({
		schema: KeyStorageConfigSchema,
		fieldGroups: [
			{
				id: 'basic',
				label: 'Basic Settings',
				description: 'Core key storage configuration settings',
				fields: ['name', 'description', 'keyDriverType'],
				collapsible: false
			},
			{
				id: 'driver',
				label: 'Driver Configuration',
				description:
					'Plugin-specific settings for the selected key storage driver',
				fields: ['configData'],
				collapsible: false
			},
			{
				id: 'security',
				label: 'Security',
				description: 'Added security for the handling of key material',
				fields: ['cryptoKeyId'],
				collapsible: true,
				defaultExpanded: false,
				advanced: true
			},
			{
				id: 'activation',
				label: 'Activation',
				description: 'Activation settings for the key storage configuration',
				fields: [
					'enableActivation',
					'autoActivation',
					'verifyActivation',
					'activationCodeToVerify'
				],
				collapsible: true,
				defaultExpanded: false,
				advanced: true
			}
		],
		labelMap: {
			keyDriverType: 'Key Storage Driver',
			configData: 'Driver Configuration',
			cryptoKeyId: 'Encryption Key'
		},
		fieldConfigs: {
			keyDriverType: {
				type: 'select' as const,
				label: 'Key Storage Driver',
				description: 'Select which backing system will store and use keys.',
				options: pluginRegistry.keyDrivers.options()
			},
			cryptoKeyId: {
				cryptoKeyId: 'Crypto Key ID',
				description:
					'Select a cryptographic key to use for encrypting key material.'
			},
			enableActivation: {
				description: 'Require activation for this key storage configuration.'
			},
			autoActivation: {
				description:
					'Persist the activation code and activate automatically on application startup.'
			},
			verifyActivation: {
				description:
					'Ensure the resulting activation code matches a particular value (password-based protection).'
			},
			activationCodeToVerify: {
				type: 'secret' as const,
				description:
					'Resulting activation code from an activation attempt must equal this value.'
			}
		},
		queryFields: {
			cryptoKeyId: {
				method: getKeyList,
				requestSchema: GetKeyListRequestSchema,
				listItemSchema: KeySchema,
				valueField: 'id',
				labelField: 'name',
				displayFields: ['id', 'name'],
				searchFields: ['id', 'name'],
				pageSize: 10,
				createUrl: resolve('keys/keys/create'),
				itemName: 'Key'
			}
		},
		conditionsMap: {
			// Plugin-scoped conditions (e.g. p11kms local/proxy mode fields)
			// dispatch on the selected keyDriverType
			...pluginRegistry.keyDrivers.mergedConfigOptions().conditionsMap,
			autoActivation: conditions.showWhen('enableActivation', true),
			verifyActivation: conditions.showWhen('enableActivation', true),
			activationCodeToVerify: conditions.showWhenAll({
				verifyActivation: true,
				enableActivation: true
			})
		},
		anyFields: {
			configData: (formData: Record<string, unknown>) =>
				pluginRegistry.keyDrivers.configSchemas(formData.keyDriverType)
		}
	}),

	list: {
		method: getKeyStorageConfigList,
		requestSchema: GetKeyStorageConfigListRequestSchema,
		listItemSchema: KeyStorageConfigSchema,
		valueField: 'id',
		labelField: 'name',
		descriptionField: 'description'
	},

	resultId: (data) => (data as { id?: string }).id
};
