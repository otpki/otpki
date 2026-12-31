import * as z from 'zod/v4';

import { importKeyFormSchema } from './keyFormSchema';

export const caCreateSchema = z.object({
	name: z
		.string()
		.min(3, 'Name must be at least 3 characters')
		.max(64, 'Name must be at most 64 characters'),
	description: z.string().optional(),
	providerId: z.string().min(1, 'A provider type is required'),
	providerConfig: z.record(z.string(), z.any()).default({}),
	issuer: z.string().min(1, 'An issuer mode is required'),
	issuerCertificateAuthorityId: z.string().uuid().optional(),
	certificateProfileId: z
		.string()
		.uuid()
		.min(1, 'A certificate profile is required'),
	keyId: z.string().uuid().optional(),
	alternativeKeyId: z.string().uuid().optional(),
	ephemeralEndEntity: z.boolean().default(false),
	ephemeralCertificate: z.boolean().default(false),
	leaveEndEntityUnfinished: z.boolean().default(false),
	rejectKeyReuse: z.boolean().default(false),
	enforceUniquePublicKeys: z.boolean().default(false),
	addEditEndEntityApprovalProfileId: z.string().uuid().optional(),
	revocationApprovalProfileId: z.string().uuid().optional(),
	caActivationApprovalProfileId: z.string().uuid().optional(),
	publisherIds: z.array(z.string().uuid()).default([])
});

export const caUpdateSchema = caCreateSchema;

export const importBundleFormSchema = z.object({
	certificateAuthority: caCreateSchema,
	keyConfig: importKeyFormSchema,
	format: z.string().default('pem-bundle'),
	data: z
		.instanceof(File, { message: 'Please upload a bundle file.' })
		.refine((f) => f.size > 0, 'Bundle file cannot be empty'),
	password: z.string().optional()
});

export const importCertificateAuthorityFormSchema = z.object({
	certificateAuthority: caCreateSchema,
	keyConfig: importKeyFormSchema,
	keyFormat: z.string().default('pkcs8-pem'),
	keyMaterial: z
		.instanceof(Uint8Array)
		.or(z.string())
		.default(new Uint8Array()),
	password: z.string().optional(),
	certificateChain: z
		.array(
			z.object({
				format: z.string(),
				data: z.instanceof(Uint8Array)
			})
		)
		.default([])
});

export const externalCertificateAuthorityImportSchema = z.object({
	certificateAuthority: caCreateSchema.omit({ providerConfig: true }),
	certificateChain: z
		.array(
			z.object({
				format: z.string().min(1),
				data: z.instanceof(Uint8Array)
			})
		)
		.min(1, 'Upload at least one CA certificate.')
});
