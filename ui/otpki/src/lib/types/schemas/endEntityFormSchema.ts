import * as z from 'zod/v4';

export const endEntityFormSchema = z.object({
	status: z.union([z.number().int(), z.string()]).optional(),
	remainingRequests: z.number().int().nonnegative().optional(),
	description: z.string().optional(),
	endEntityProfileId: z.uuid({
		version: 'v7',
		message: 'End entity profile is required'
	}),
	displayName: z.string().optional(),
	loginId: z.string().optional(),
	password: z.string().optional(),
	passwordClear: z.string().optional(),
	email: z.string().optional(),
	certificateProfileId: z.uuid({
		version: 'v7',
		message: 'Certificate profile is required'
	}),
	certificateAuthorityId: z.uuid({
		version: 'v7',
		message: 'Certificate authority is required'
	}),
	keyRecoverable: z.boolean().optional(),
	publisherIds: z.array(z.uuid({ version: 'v7' })).default([]),
	validityStartTimeOffset: z.string().optional(),
	validityStartDate: z.string().optional(),
	validityEndTimeOffset: z.string().optional(),
	validityEndDate: z.string().optional(),
	providerId: z.string().optional(),
	providerConfig: z.record(z.string(), z.any()).default({})
});

export type EndEntityFormSchema = z.infer<typeof endEntityFormSchema>;
