import * as z from 'zod/v4';

export const certificateProfileFormSchema = z.object({
	name: z.string().min(3, 'Name must be at least 3 characters'),
	description: z.string().optional(),
	purpose: z.string().min(1, 'Certificate profile purpose is required'),
	providerId: z.string().min(1, 'Provider type is required'),
	providerConfig: z.record(z.string(), z.any()).default({}),

	// Validity
	validityDuration: z.string().optional(),
	validityEndDate: z.string().optional(),
	validityOffset: z.string().optional(),
	allowValidityOverride: z.boolean().optional(),
	allowExpiredValidityEndDate: z.boolean().optional(),
	forbiddenExpirationDays: z.array(z.string()).optional(),
	expirationAdjustmentDirection: z.string().optional(),

	// Issuance behavior
	ephemeralCertificate: z.boolean().optional(),
	allowedCertificateAuthorityIds: z.array(z.string().uuid()).optional(),
	addEditEndEntityApprovalProfileId: z.string().uuid().optional(),
	revocationApprovalProfileId: z.string().uuid().optional(),
	publisherIds: z.array(z.string().uuid()).optional()
});

export type CertificateProfileFormSchema = z.infer<
	typeof certificateProfileFormSchema
>;
