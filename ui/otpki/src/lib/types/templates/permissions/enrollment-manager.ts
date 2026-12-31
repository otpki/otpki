import { Workflow } from '@lucide/svelte';

import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';

import { allow, type PermissionTemplate } from './types';

export const enrollmentManager: PermissionTemplate = {
	id: 'enrollment-manager',
	name: 'Enrollment Manager',
	description: 'Configures enrollment protocols.',
	icon: Workflow,
	permissions: [
		// Required for UI permission checks
		allow(Resource.ROLE, Action.READ),

		allow(Resource.CERTIFICATE_AUTHORITY, Action.READ),
		allow(Resource.CERTIFICATE_PROFILE, Action.READ),
		allow(Resource.END_ENTITY_PROFILE, Action.READ),
		allow(Resource.END_ENTITY, Action.ENROLL),
		allow(Resource.END_ENTITY, Action.READ)
	]
};
