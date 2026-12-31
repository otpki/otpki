import { clone, type Message } from '@bufbuild/protobuf';

import type { ForeignKeyMapping } from '#lib/types/components/table.svelte';
import { Resource } from '#proto/otpki/common/auth/v1/auth_pb';
import {
	ConflictStrategy,
	type ExportData,
	ExportDataSchema
} from '#proto/otpki/common/core/importer/v1/importer_pb';

import { formatFieldLabel } from './protobuf-forms';

export type ExportModelKey = Exclude<keyof ExportData, keyof Message>;
export type ExportRecord = Record<string, unknown[]>;
export const exportRecord = (data: ExportData | undefined): ExportRecord =>
	(data ?? {}) as unknown as ExportRecord;

export interface ExportModel {
	key: string; // js name
	label: string;
	count: number;
}

// localName of the ExportData model holding msg type
export const exportKeyForType = (
	typeName: string | undefined
): string | undefined =>
	typeName
		? ExportDataSchema.fields.find(
				(f) =>
					f.fieldKind === 'list' &&
					f.listKind === 'message' &&
					f.message?.typeName === typeName
			)?.localName
		: undefined;

// Extract the foreign-key values a row holds for a given mapping, normalized to
// scalar search values (handles single values and repeated/array fields).
export const toForeignKeyValues = (
	value: unknown,
	mapping: ForeignKeyMapping
): (string | number | bigint)[] => {
	const values = Array.isArray(value) ? value : value ? [value] : [];
	return values
		.map((v) => {
			if (v && typeof v === 'object') {
				const record = v as Record<string, unknown>;
				const searchField = mapping.searchField || mapping.field || 'id';
				return record[searchField] ?? record.id;
			}
			return v;
		})
		.filter((v): v is string | number | bigint => {
			return (
				typeof v === 'string' || typeof v === 'number' || typeof v === 'bigint'
			);
		});
};

// Non-empty models of a snapshot, in schema order
export const countModels = (data: ExportData): ExportModel[] => {
	const rows = exportRecord(data);
	return ExportDataSchema.fields
		.map((f) => ({
			key: f.localName,
			label: formatFieldLabel(f.localName),
			count: (rows[f.localName] ?? []).length
		}))
		.filter((m) => m.count > 0);
};

// Auth resource gating each exportable model. Models without an entry are not
// permission-gated in the UI.
const MODEL_RESOURCES: Record<string, Resource> = {
	permissions: Resource.ROLE,
	roles: Resource.ROLE,
	approvalProfiles: Resource.APPROVAL_PROFILE,
	endEntityProfiles: Resource.END_ENTITY_PROFILE,
	endEntities: Resource.END_ENTITY,
	keyStorageConfigs: Resource.KEY_STORAGE_CONFIG,
	keys: Resource.KEY,
	certificateProfiles: Resource.CERTIFICATE_PROFILE,
	customEkus: Resource.EXTENDED_KEY_USAGE,
	customCertificateExtensions: Resource.CERTIFICATE_EXTENSION,
	certificateAuthorities: Resource.CERTIFICATE_AUTHORITY,
	issuanceRequests: Resource.CERTIFICATE_AUTHORITY,
	certificates: Resource.CERTIFICATE,
	certificateAuthorityCertificates: Resource.CERTIFICATE_AUTHORITY,
	certificateAuthorityKeys: Resource.CERTIFICATE_AUTHORITY,
	publishers: Resource.PUBLISHER,
	enrollmentRequests: Resource.END_ENTITY,
	endEntityIssuanceRequests: Resource.END_ENTITY,
	revokedCertificateInfo: Resource.CERTIFICATE
};

export interface ExportModelInfo {
	key: string; // js name
	label: string;
	resource?: Resource;
}

// All exportable models, in schema order
export const exportModels = (): ExportModelInfo[] =>
	ExportDataSchema.fields
		.filter((f) => f.fieldKind === 'list' && f.listKind === 'message')
		.map((f) => ({
			key: f.localName,
			label: formatFieldLabel(f.localName),
			resource: MODEL_RESOURCES[f.localName]
		}));

// Copy of a snapshot keeping only the given models
export const filterExportData = (
	data: ExportData,
	keep: ReadonlySet<string>
): ExportData => {
	const filtered = clone(ExportDataSchema, data);
	const rows = exportRecord(filtered);
	for (const f of ExportDataSchema.fields) {
		if (f.fieldKind === 'list' && !keep.has(f.localName)) {
			rows[f.localName] = [];
		}
	}
	return filtered;
};

export type ConflictStrategyKey = 'error' | 'skip' | 'upsert';

export const STRATEGY_OPTIONS: {
	value: ConflictStrategyKey;
	label: string;
	description: string;
	strategy: ConflictStrategy;
}[] = [
	{
		value: 'error',
		label: 'Error on conflict',
		description: 'Abort the entire restore if any record already exists.',
		strategy: ConflictStrategy.ERROR
	},
	{
		value: 'skip',
		label: 'Skip existing',
		description: 'Keep existing records and import only the new ones.',
		strategy: ConflictStrategy.SKIP
	},
	{
		value: 'upsert',
		label: 'Replace existing',
		description:
			'Delete existing records (and dependents, by cascade) and replace them with the imported copy.',
		strategy: ConflictStrategy.UPSERT
	}
];

export const strategyForKey = (key: ConflictStrategyKey): ConflictStrategy =>
	STRATEGY_OPTIONS.find((o) => o.value === key)?.strategy ??
	ConflictStrategy.ERROR;
