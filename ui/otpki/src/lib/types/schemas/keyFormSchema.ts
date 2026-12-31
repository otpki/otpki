import * as z from 'zod/v4';

const KEY_NAME_PATTERN = /^[a-zA-Z0-9:/_-]+$/;
const KEY_NAME_PATTERN_MESSAGE =
	'Name may only contain letters, numbers, and the characters : / _ -';

const baseFormSchema = z.object({
	name: z
		.string()
		.min(1, 'Name is required')
		.regex(KEY_NAME_PATTERN, KEY_NAME_PATTERN_MESSAGE),
	description: z.string().optional(),
	keyDriverType: z.string().optional(),
	keyStorageConfigId: z.uuid({
		version: 'v7',
		message: 'Key storage config is required'
	}),
	keyConfigData: z.any().optional()
});

export const keyFormSchema = baseFormSchema
	.clone()
	.extend({ keyType: z.string().min(1, 'Key type is required') });
export const importKeyFormSchema = baseFormSchema.clone();

export type KeyFormSchema = z.infer<typeof keyFormSchema>;
export type ImportKeyFormSchema = z.infer<typeof importKeyFormSchema>;
