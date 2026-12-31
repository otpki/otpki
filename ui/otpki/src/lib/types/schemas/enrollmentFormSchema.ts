import * as z from 'zod/v4';

import { endEntityFormSchema } from '#lib/types/schemas/endEntityFormSchema';

export const fileDataSchema = z
	.instanceof(File, { message: 'Please upload a certificate request file.' })
	.refine((f) => f.size > 0, 'Certificate request file cannot be empty');

// Server-side key generation / key recovery options shared by both enrollment
// flows. requestData stays optional: server key generation produces the
// request artifact, and a key recovery claim needs no artifact at all.
const keystoreFieldsSchema = {
	serverKeyGeneration: z.boolean().optional(),
	serverKeyType: z.string().optional(),
	keystoreFormat: z.string().optional(),
	keystorePassword: z.string().optional()
};

export const manualEnrollmentFormSchema = endEntityFormSchema.extend({
	// Optional — submitting without a request creates the end entity only
	requestData: fileDataSchema.optional(),
	...keystoreFieldsSchema
});

export const existingEndEntityEnrollmentFormSchema = endEntityFormSchema
	// All end entity fields optional: unchanged fields keep persisted values.
	.partial()
	.extend({
		endEntityId: z.uuid({
			version: 'v7',
			message: 'End entity is required'
		}),
		// Auto-populated from the selected end entity and still required — an
		// end entity always has a profile, and clearing it would be rejected.
		endEntityProfileId: z.uuid({
			version: 'v7',
			message: 'End entity profile is required'
		}),
		// Optional — server key generation synthesizes the request, and a key
		// recovery claim needs no artifact. The transform enforces it otherwise.
		requestData: fileDataSchema.optional(),
		// Enrollment credential for the existing end entity, not an EE update.
		password: z.string().optional(),
		...keystoreFieldsSchema
	});
