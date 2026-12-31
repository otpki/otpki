import * as z from 'zod/v4';

// User
export const userFormSchema = z.object({
	username: z
		.string()
		.min(3, 'Username must be at least 3 characters')
		.max(64, 'Username must be at most 64 characters'),
	firstName: z.string().max(127, 'First name is too long'),
	lastName: z.string().max(127, 'Last name is too long'),
	email: z.email('Must be a valid email address'),
	description: z.string().max(255, 'Description is too long').optional(),
	disabled: z.boolean().optional(),
	groups: z.array(z.uuid({ version: 'v7' })).optional()
});

// Group
export const groupFormSchema = z.object({
	name: z
		.string()
		.min(3, 'Name must be at least 3 characters')
		.max(127, 'Name must be at most 127 characters'),
	description: z.string().max(255, 'Description is too long').optional()
});

// Role
export const roleFormSchema = z.object({
	name: z
		.string()
		.min(3, 'Name must be at least 3 characters')
		.max(127, 'Name must be at most 127 characters'),
	description: z.string().max(255, 'Description is too long').optional(),
	systemRole: z.boolean().default(false).optional()
});

// Approval Profile
export const approvalProfileFormSchema = z.object({
	name: z
		.string()
		.min(3, 'Name must be at least 3 characters')
		.max(127, 'Name must be at most 127 characters'),
	description: z.string().max(255, 'Description is too long').optional(),
	numApprovalsRequired: z
		.number()
		.int()
		.min(1, 'At least 1 approval is required')
		.default(1),
	approverRoleIds: z.array(z.uuid({ version: 'v7' })).optional(),
	approverGroupIds: z.array(z.uuid({ version: 'v7' })).optional(),
	approverUserIds: z.array(z.uuid({ version: 'v7' })).optional()
});

// OIDC Provider
// redirect URIs may be absolute (https://...) or root-relative (/auth/callback) —
// relative paths resolve dynamically against the origin the login started on.
// Protocol-relative "//host" is rejected (open-redirect risk).
const uriRef = (message: string) =>
	z
		.string()
		.refine(
			(v) => /^[a-zA-Z][a-zA-Z0-9+.-]*:\S*$/.test(v) || /^\/[^/\s]/.test(v),
			message
		);

export const oidcProviderFormSchema = z.object({
	name: z
		.string()
		.min(3, 'Name must be at least 3 characters')
		.max(127, 'Name must be at most 127 characters'),
	clientId: z.string().min(1, 'Client ID is required'),
	clientSecret: z.string().optional(),
	issuerUrl: z.url('Must be a valid URL'),
	// server-side discovery URL — must be absolute when set, empty allowed
	backchannelUrl: z.url('Must be a valid URL').or(z.literal('')).optional(),
	redirectUrl: uriRef('Must be a valid absolute URL or root-relative path').min(
		1,
		'Redirect URL is required'
	),
	postLogoutUrl: uriRef(
		'Must be a valid absolute URL or root-relative path'
	).optional(),
	scopes: z.array(z.string()).optional(),
	maxSkew: z.string().default('10s'),
	sessionMaxInactive: z
		.string()
		.optional()
		.default(`${60 * 60}s`), // 1hr
	sessionMaxLength: z
		.string()
		.optional()
		.default(`${60 * 60 * 24}s`), // 24hr
	createUnknownUsers: z.boolean().default(true).optional(),
	createUnknownRoles: z.boolean().default(true).optional(),
	x509DirectGrantEnabled: z.boolean().default(false).optional(),
	x509CertForwardHeader: z.string().default('Client-Cert').optional()
});
