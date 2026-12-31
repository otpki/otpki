import * as z from 'zod/v4';

import {
	sanAttributeSchema,
	subjectDnAttributeSchema
} from './subjectAttributeSchemas';

const baseTime = {
	seconds: z.bigint(),
	nanos: z.number()
};

const baseExt = {
	id: z.string(),
	critical: z.boolean(),
	value: z.instanceof(Uint8Array)
};

// Certificate Template Schema
export const certificateTemplateSchema = z.object({
	// Public key information
	publicKey: z.instanceof(Uint8Array).optional(),
	alternativePublicKey: z.instanceof(Uint8Array).optional(),

	// Certificate extensions
	extensions: z.array(z.object(baseExt)).optional(),

	// Subject information
	subjectDnAttributes: z.array(subjectDnAttributeSchema).optional(),
	subjectAlternativeNameAttributes: z.array(sanAttributeSchema).optional(),

	// Issuance information
	certificateProfileId: z.uuid({
		version: 'v7',
		message: 'Certificate profile is required'
	}),
	certificateAuthorityId: z.uuid({ version: 'v7' }).optional(),

	// Validity period configuration
	validityStartTimeOffset: z.object(baseTime).optional(),
	validityStartDate: z.object(baseTime).optional(),
	validityEndTimeOffset: z.object(baseTime).optional(),
	validityEndDate: z.object(baseTime).optional(),

	// Name constraints (permitted)
	permittedDnsDomains: z.array(z.string()).optional(),
	permittedIpRanges: z.array(z.string()).optional(),
	permittedEmailAddresses: z.array(z.string()).optional(),
	permittedUriDomains: z.array(z.string()).optional(),

	// Name constraints (excluded)
	excludedDnsDomains: z.array(z.string()).optional(),
	excludedIpRanges: z.array(z.string()).optional(),
	excludedEmailAddresses: z.array(z.string()).optional(),
	excludedUriDomains: z.array(z.string()).optional(),

	// Custom certificate extensions
	customCertificateExtensionIds: z.array(z.uuid({ version: 'v7' })).optional()
});

export type CertificateTemplate = z.infer<typeof certificateTemplateSchema>;
