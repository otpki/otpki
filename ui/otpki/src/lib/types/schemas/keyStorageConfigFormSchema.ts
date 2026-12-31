import * as z from 'zod/v4';

// Key store config
export const keyStorageConfigFormSchema = z
	.object({
		name: z.string().min(3, 'Name must be at least 3 characters'),
		description: z.string().optional(),
		keyDriverType: z.string().min(1, 'Key driver type is required'),
		configData: z.any(),
		cryptoKeyId: z.uuid({ version: 'v7' }).optional(),
		enableActivation: z.boolean().optional(),
		autoActivation: z.boolean().optional(),
		verifyActivation: z.boolean().optional(),
		activationCodeToVerify: z.string().optional()
	})
	.refine(
		(data) =>
			!data.verifyActivation ||
			(data.activationCodeToVerify?.trim().length ?? 0) > 0,
		{
			path: ['activationCodeToVerify'],
			message:
				'Activation code to verify is required when verify activation is enabled.'
		}
	);

export type KeyStorageConfigFormSchema = z.infer<
	typeof keyStorageConfigFormSchema
>;
