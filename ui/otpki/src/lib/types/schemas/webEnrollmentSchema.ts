import * as z from 'zod/v4';

const MAX_FILE_SIZE = 50 * 1024; // 50KB max for CSR files

const csrFileUpload = z
	.instanceof(File, { message: 'Please upload a CSR file.' })
	.refine((f) => f.name == '' || f.size > 0, 'CSR cannot be empty')
	.refine(
		(f) => f.size <= MAX_FILE_SIZE,
		`CSR file must be less than ${MAX_FILE_SIZE / 1024}KB`
	);

export const webEnrollFormSchema = z
	.object({
		csrData: csrFileUpload.optional(),
		csrId: z.uuid({ version: 'v7' }).optional(),
		mode: z.string(),
		endEntityId: z.uuid({ version: 'v7' }).optional(),
		endEntityProfileId: z.uuid({ version: 'v7' }).optional(),
		certificateProfileId: z.uuid({ version: 'v7' }).optional(),
		certificateAuthorityId: z.uuid({ version: 'v7' }).optional(),
		loginIdScheme: z.string().optional(),
		loginIdParts: z.array(z.string()).optional(),
		loginIdFixed: z.string().optional(),
		loginIdRandomLength: z.number().int().nonnegative().optional(),
		loginIdPrefix: z.string().optional(),
		loginIdPostfix: z.string().optional(),
		issueCertificate: z.boolean()
	})
	.superRefine((data, ctx) => {
		// enrolling an existing end entity identifies it by endEntityId, its
		// persisted profile applies. Creating a new one requires a profile.
		if (!data.endEntityId && !data.endEntityProfileId) {
			ctx.addIssue({
				code: 'custom',
				path: ['endEntityProfileId'],
				message: 'End entity profile is required'
			});
		}
	});

export type WebEnrollFormSchema = z.infer<typeof webEnrollFormSchema>;
