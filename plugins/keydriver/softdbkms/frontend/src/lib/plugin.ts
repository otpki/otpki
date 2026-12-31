import type { PluginRegistry } from '#lib/plugins/registry';

import { ImportKeyPluginRequestSchema } from './gen/otpki/public/plugin/key_driver/softdbkms/v1/softdbkms_pb';
import { importKeySchema } from './schemas';

export function register(registry: PluginRegistry): void {
	registry.keyDrivers.register({
		id: 'softdbkms',
		label: 'SoftDBKMS',
		importKey: {
			schemas: {
				formSchema: ImportKeyPluginRequestSchema,
				zodSchema: importKeySchema
			},
			labelMap: {
				keyDataBytes: 'Key File',
				password: 'Key Password'
			},
			fieldConfigs: {
				'keyConfigData.keyDataBytes': {
					description:
						'Supported formats are PKCS#8, PKCS#1 RSA, and OpenSSH. Use the password below for encrypted private keys.'
				},
				'keyConfigData.password': {
					type: 'secret',
					description:
						'Leave blank for unencrypted keys. Used only during import-time decryption and not stored.'
				}
			},
			fileUploadFields: {
				'keyConfigData.keyDataBytes': {
					accept: '.pem,.key,.der,.p8',
					readAs: 'bytes'
				}
			}
		}
	});
}
