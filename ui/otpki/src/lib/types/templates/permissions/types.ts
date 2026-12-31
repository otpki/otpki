import { create } from '@bufbuild/protobuf';
import { type LucideIcon } from '@lucide/svelte';

import {
	Action,
	type Permission,
	PermissionSchema,
	Resource
} from '#proto/otpki/common/auth/v1/auth_pb';

export type PermissionTemplate = {
	id: string;
	name: string;
	description: string;
	icon: LucideIcon;
	permissions: Permission[];
};

export const allow = (
	resourceType: Resource,
	actionType: Action,
	objectId: string = ''
): Permission =>
	create(PermissionSchema, {
		isAllowed: true,
		resourceType,
		actionType,
		objectId: objectId || undefined
	});

export const crud = (resourceType: Resource): Permission[] => [
	allow(resourceType, Action.CREATE),
	allow(resourceType, Action.READ),
	allow(resourceType, Action.UPDATE),
	allow(resourceType, Action.DELETE)
];
