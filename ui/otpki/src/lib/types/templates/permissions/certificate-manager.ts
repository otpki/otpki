import { Signature } from '@lucide/svelte';

import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';

import { allow, type PermissionTemplate } from './types';

export const certificateManager: PermissionTemplate = {
	id: 'certificate-manager',
	name: 'Certificate Manager',
	description: 'Approve, issue, and revoke end-entity certificates.',
	icon: Signature,
	permissions: [
		// Required for UI permission checks
		allow(Resource.ROLE, Action.READ),

		allow(Resource.CERTIFICATE, Action.CREATE),
		allow(Resource.CERTIFICATE, Action.REVOKE),
		allow(Resource.CERTIFICATE, Action.READ),

		allow(Resource.WORK_ITEM, Action.READ),
		allow(Resource.WORK_ITEM, Action.UPDATE),

		allow(Resource.END_ENTITY, Action.ENROLL),
		allow(Resource.END_ENTITY, Action.READ),
		allow(Resource.END_ENTITY, Action.UPDATE),
		allow(Resource.END_ENTITY_PROFILE, Action.READ),
		allow(Resource.CERTIFICATE_PROFILE, Action.READ),
		allow(Resource.CERTIFICATE_AUTHORITY, Action.READ)
	]
};
