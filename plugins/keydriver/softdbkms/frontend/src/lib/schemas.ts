import * as z from 'zod/v4';

export const importKeySchema = z.object({
	keyDataBytes: z.file(),
	password: z.string().optional()
});
