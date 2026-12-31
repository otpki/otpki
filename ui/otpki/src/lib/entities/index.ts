import { approvalProfileEntity } from './approvalProfile';
import { certificateAuthorityEntity } from './certificateAuthority';
import { certificateProfileEntity } from './certificateProfile';
import { endEntityProfileEntity } from './endEntityProfile';
import { keyEntity } from './key';
import { keyStorageConfigEntity } from './keyStorageConfig';
import { publisherEntity } from './publisher';
import type { EntityDescriptor } from './types';

export type { EntityDescriptor, EntityListConfig } from './types';
export { mergeFieldOptions } from './types';

export {
	approvalProfileEntity,
	certificateAuthorityEntity,
	certificateProfileEntity,
	endEntityProfileEntity,
	keyEntity,
	keyStorageConfigEntity,
	publisherEntity
};

// Registry of all entity descriptors, keyed by EntityDescriptor.key. Forms
// and wizard flows look entities up through here so a descriptor only ever
// has one definition site.
export const entities = {
	[keyEntity.key]: keyEntity,
	[keyStorageConfigEntity.key]: keyStorageConfigEntity,
	[approvalProfileEntity.key]: approvalProfileEntity,
	[certificateProfileEntity.key]: certificateProfileEntity,
	[certificateAuthorityEntity.key]: certificateAuthorityEntity,
	[endEntityProfileEntity.key]: endEntityProfileEntity,
	[publisherEntity.key]: publisherEntity
} as const satisfies Record<string, EntityDescriptor>;

export type EntityKey = keyof typeof entities;

export function getEntity(key: EntityKey): EntityDescriptor {
	return entities[key];
}
