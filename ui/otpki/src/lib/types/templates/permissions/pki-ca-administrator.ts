import { ShieldCheck } from '@lucide/svelte';

import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';

import { allow, crud, type PermissionTemplate } from './types';

export const pkiCaAdministrator: PermissionTemplate = {
	id: 'pki-ca-administrator',
	name: 'PKI/CA Administrator',
	description: 'Manages CA configuration, installation, and daily operations.',
	icon: ShieldCheck,
	permissions: [
		// Required for UI permission checks
		allow(Resource.ROLE, Action.READ),

		...crud(Resource.CERTIFICATE_AUTHORITY),
		allow(Resource.CERTIFICATE, Action.CREATE),
		allow(Resource.CERTIFICATE, Action.READ),

		...crud(Resource.CERTIFICATE_PROFILE),
		...crud(Resource.END_ENTITY_PROFILE),
		...crud(Resource.CERTIFICATE_EXTENSION),
		...crud(Resource.EXTENDED_KEY_USAGE),

		...crud(Resource.PUBLISHER),

		allow(Resource.KEY_STORAGE_CONFIG, Action.READ),
		allow(Resource.KEY, Action.READ),

		allow(Resource.TASKLOG, Action.READ),

		...crud(Resource.END_ENTITY),
		allow(Resource.END_ENTITY, Action.ENROLL),
		allow(Resource.END_ENTITY, Action.REVOKE),
		allow(Resource.CERTIFICATE, Action.REVOKE),

		allow(Resource.WORK_ITEM, Action.READ)
	]
};
