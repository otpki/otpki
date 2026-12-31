import * as z from 'zod/v4';

const positiveIntegerSchema = z.preprocess((value) => {
	if (typeof value === 'number') {
		return value;
	}

	if (typeof value === 'string') {
		const trimmed = value.trim();
		if (!trimmed) return Number.NaN;
		return Number.parseInt(trimmed, 10);
	}

	return value;
}, z.number().int().positive());

const protobufDurationSchema = z
	.string()
	.regex(
		/^(\d+(?:\.\d+)?)s$/,
		'Duration must be in protobuf format, for example 3600s.'
	)
	.refine((value) => Number.parseFloat(value) > 0, {
		message: 'Duration must be greater than zero.'
	});

const activationDurationSchema = z
	.union([z.literal(''), z.literal('0s'), protobufDurationSchema])
	.transform((value) => (value === '' || value === '0s' ? undefined : value));

const normalizedHexShareSchema = z
	.string()
	.regex(/^[0-9a-fA-F]+$/, 'Secret shares must be hexadecimal.');

export const splitSecretFormSchema = z
	.object({
		secret: z.string().trim().min(1, 'Enter a secret to split.'),
		threshold: positiveIntegerSchema,
		shares: positiveIntegerSchema,
		generateForms: z.boolean().default(false)
	})
	.refine((value) => value.shares >= value.threshold, {
		path: ['shares'],
		message: 'Shares must be greater than or equal to threshold.'
	});

export const activationInputSchema = z.discriminatedUnion(
	'activationInputMode',
	[
		z.object({
			activationInputMode: z.literal('code'),
			useAutoActivation: z.literal(false),
			activationCode: z
				.string()
				.trim()
				.min(1, 'Provide an activation code to continue.'),
			activationSecrets: z.array(normalizedHexShareSchema),
			activationDuration: activationDurationSchema
		}),
		z.object({
			activationInputMode: z.literal('secrets'),
			useAutoActivation: z.literal(false),
			activationCode: z.string(),
			activationSecrets: z
				.array(normalizedHexShareSchema)
				.min(1, 'Provide one or more activation secret shares to continue.'),
			activationDuration: activationDurationSchema
		}),
		z.object({
			activationInputMode: z.literal('auto'),
			useAutoActivation: z.literal(true),
			activationCode: z.string(),
			activationSecrets: z.array(normalizedHexShareSchema),
			activationDuration: activationDurationSchema
		})
	]
);
