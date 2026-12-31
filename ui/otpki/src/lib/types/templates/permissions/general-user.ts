import { UserRound } from '@lucide/svelte';

import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';

import { allow, type PermissionTemplate } from './types';

export const generalUser: PermissionTemplate = {
	id: 'general-user',
	name: 'General User',
	description:
		'Self-service portal user: redeem an enrollment code and receive a certificate.',
	icon: UserRound,
	permissions: [
		// Required for UI permission checks
		allow(Resource.ROLE, Action.READ),

		// Enrollment transitively covers the end entity, profile, CA, and
		// certificate operations performed during enrollment. an enroll-only
		// user cannot manage end entities directly
		allow(Resource.END_ENTITY, Action.ENROLL)
	]
};
