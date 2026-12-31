import { ScanEye } from '@lucide/svelte';

import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';

import { allow, crud, type PermissionTemplate } from './types';

export const auditorSecurityOfficer: PermissionTemplate = {
	id: 'auditor-security-officer',
	name: 'Auditor / Security Officer',
	description:
		'Reviews audit logs and approval flows; read-only across the system.',
	icon: ScanEye,
	permissions: [
		allow(Resource.TASKLOG, Action.READ),

		allow(Resource.CERTIFICATE_AUTHORITY, Action.READ),
		allow(Resource.CERTIFICATE, Action.READ),
		allow(Resource.END_ENTITY, Action.READ),
		allow(Resource.KEY, Action.READ),
		allow(Resource.KEY_STORAGE_CONFIG, Action.READ),
		allow(Resource.CERTIFICATE_PROFILE, Action.READ),
		allow(Resource.END_ENTITY_PROFILE, Action.READ),
		allow(Resource.PUBLISHER, Action.READ),

		allow(Resource.USER, Action.READ),
		allow(Resource.ROLE, Action.READ),
		allow(Resource.GROUP, Action.READ),
		allow(Resource.OIDC_PROVIDER, Action.READ),

		...crud(Resource.APPROVAL_PROFILE),
		allow(Resource.WORK_ITEM, Action.READ),
		allow(Resource.WORK_ITEM, Action.UPDATE)
	]
};
