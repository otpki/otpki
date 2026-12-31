import * as z from 'zod/v4';

export const publisherFormSchema = z.object({
	name: z.string().min(3, 'Name must be at least 3 characters'),
	description: z.string().optional(),
	publisherType: z.string().min(1, 'Publisher type is required'),
	configData: z.record(z.string(), z.any()).default({})
});

export type PublisherFormSchema = z.infer<typeof publisherFormSchema>;
