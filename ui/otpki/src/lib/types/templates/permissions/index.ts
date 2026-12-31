import { auditorSecurityOfficer } from './auditor-security-officer';
import { certificateManager } from './certificate-manager';
import { cryptoOfficer } from './crypto-officer';
import { enrollmentManager } from './enrollment-manager';
import { generalUser } from './general-user';
import { pkiCaAdministrator } from './pki-ca-administrator';
import type { PermissionTemplate } from './types';

export { allow, crud, type PermissionTemplate } from './types';

export const permissionTemplates: PermissionTemplate[] = [
	pkiCaAdministrator,
	certificateManager,
	auditorSecurityOfficer,
	cryptoOfficer,
	enrollmentManager,
	generalUser
];
