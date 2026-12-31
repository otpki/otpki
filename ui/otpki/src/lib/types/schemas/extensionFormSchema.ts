import * as z from 'zod/v4';

export const createCustomExtensionFormSchema = z.object({
	oid: z.string().min(3, 'OID is required').max(255, 'OID is too long'),
	name: z.string().min(1, 'Name is required').max(127, 'Name is too long'),
	description: z
		.string()
		.max(255, 'Description is too long')
		.default('')
		.nullish(),
	critical: z.boolean().nullish(),
	required: z.boolean().nullish(),
	dynamic: z.boolean().nullish(),
	valueEncoding: z.string(),
	value: z.string().optional()
});

export const createCustomExtendedKeyUsageFormSchema = z.object({
	oid: z.string().min(3, 'OID is required').max(255, 'OID is too long'),
	name: z.string().min(1, 'Name is required').max(127, 'Name is too long'),
	description: z
		.string()
		.max(255, 'Description is too long')
		.default('')
		.nullish()
});
