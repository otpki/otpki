import { KeyRound } from '@lucide/svelte';

import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';

import { allow, crud, type PermissionTemplate } from './types';

export const cryptoOfficer: PermissionTemplate = {
	id: 'crypto-officer',
	name: 'Crypto Officer',
	description: 'Manages cryptographic modules (HSM) and key generation.',
	icon: KeyRound,
	permissions: [
		// Required for UI permission checks
		allow(Resource.ROLE, Action.READ),

		...crud(Resource.KEY),
		...crud(Resource.KEY_STORAGE_CONFIG),

		allow(Resource.CERTIFICATE_AUTHORITY, Action.READ),
		allow(Resource.CERTIFICATE, Action.READ),
		allow(Resource.TASKLOG, Action.READ)
	]
};
