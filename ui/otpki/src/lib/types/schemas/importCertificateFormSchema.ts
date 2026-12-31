import * as z from 'zod/v4';

const keyConfigSchema = z.object({
	name: z.string().min(1, 'Name is required'),
	description: z.string().optional(),
	keyType: z.string().min(1, 'Key type is required'),
	keyLocation: z.string().min(1, 'Storage location is required'),
	keyUsage: z.string().min(1, 'Key usage is required')
});

export const importCertificateFormSchema = z.object({
	// PKCS12 file upload
	pkcs12Data: z
		.instanceof(File, { message: 'Please upload a PKCS12 file.' })
		.refine((f) => f.size > 0, 'PKCS12 file cannot be empty'),
	password: z.string().optional(),

	// Key configuration
	keyConfig: keyConfigSchema,

	// Certificate configuration
	certificateProfileId: z.uuid({
		version: 'v7',
		message: 'Certificate profile is required'
	}),

	// Optional issuing CA
	issuingCaId: z.uuid({ version: 'v7' }).optional(),

	// Import options
	importCertificateChain: z.boolean().default(false)
});

export type ImportCertificateFormSchema = z.infer<
	typeof importCertificateFormSchema
>;
