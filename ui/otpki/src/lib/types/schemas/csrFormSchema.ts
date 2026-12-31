import * as z from 'zod/v4';

import {
	sanAttributeSchema,
	subjectDnAttributeSchema
} from './subjectAttributeSchemas';

const certificateRequestTemplateSchema = z.object({
	subjectDnAttributes: z.array(subjectDnAttributeSchema).optional(),
	subjectAlternativeNameAttributes: z.array(sanAttributeSchema).optional(),
	permittedDnsDomains: z.array(z.string()).optional(),
	permittedIpRanges: z.array(z.string()).optional(),
	permittedEmailAddresses: z.array(z.string()).optional(),
	permittedUriDomains: z.array(z.string()).optional(),
	excludedDnsDomains: z.array(z.string()).optional(),
	excludedIpRanges: z.array(z.string()).optional(),
	excludedEmailAddresses: z.array(z.string()).optional(),
	excludedUriDomains: z.array(z.string()).optional()
});

export const createCSRFromTemplateFormSchema = z.object({
	template: certificateRequestTemplateSchema,

	certificateProfileId: z.uuid({
		version: 'v7',
		message: 'Certificate profile is required'
	}),
	certificateAuthorityId: z.uuid({ version: 'v7' }).optional(),
	endEntityId: z.uuid({ version: 'v7' }).optional(),
	keyId: z.uuid({ version: 'v7', message: 'Key is required' }),
	altKeyId: z.uuid({ version: 'v7' }).optional()
	// TODO: Key needs to match algo
});

export type CreateCSRFromTemplateFormSchema = z.infer<
	typeof createCSRFromTemplateFormSchema
>;
