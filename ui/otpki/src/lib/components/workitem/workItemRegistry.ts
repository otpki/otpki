import {
	create,
	fromJson,
	type JsonObject,
	type Message,
	type MessageInitShape,
	type MessageShape,
	toBinary,
	toJson
} from '@bufbuild/protobuf';
import {
	type Any,
	anyPack,
	type BytesValue,
	FieldMaskSchema
} from '@bufbuild/protobuf/wkt';
import type { Component } from 'svelte';
import type { ZodValidationSchema } from 'sveltekit-superforms/adapters';
import * as z from 'zod/v4';

import { registry } from '#gen/registry';
import { buildEndEntityFieldOptions } from '#lib/components/forms/endEntityFieldOptions';
import JsonPayloadEditor from '#lib/components/workitem/JsonPayloadEditor.svelte';
import {
	formatTimestampString,
	type JsonPayloadEditorConfig,
	packJsonIntoBytesValue,
	parseJsonFromBytesValue,
	parsePendingJson,
	protoToJsonDisplay,
	uint8ArrayToBase64,
	type WorkItemEditor,
	type WorkItemEditProps,
	type WorkItemResourceView
} from '#lib/components/workitem/pendingData';
import { endEntityMutationEditor } from '#lib/components/workitems/endEntityPendingDataEditor';
import type { FormOptions } from '#lib/types/components/form.svelte';
import { endEntityFormSchema } from '#lib/types/schemas/endEntityFormSchema';
import { Resource, type WorkItem } from '#proto/otpki/common/auth/v1/auth_pb';
import { CertificateAuthoritySchema } from '#proto/otpki/common/core/certificate_authority/v1/certificate_authority_pb';
import {
	type EndEntity,
	EndEntitySchema
} from '#proto/otpki/common/core/end_entity/v1/end_entity_pb';
import { EnrollmentRequestSchema } from '#proto/otpki/common/core/enroller/v1/enroller_pb';
import { getCertificateAuthority } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority-CertificateAuthorityService_connectquery';
import {
	CreateEndEntityRequestSchema,
	UpdateEndEntityRequestSchema
} from '#proto/otpki/public/issuance/end_entity/v1/end_entity_pb';
import { getEndEntity } from '#proto/otpki/public/issuance/end_entity/v1/end_entity-EndEntityService_connectquery';

export type { WorkItemEditor, WorkItemResourceView };

function getPendingJson(message: Message): Record<string, unknown> | null {
	return parseJsonFromBytesValue(message as unknown as BytesValue);
}

const WORKITEM_RESOURCE_VIEWS: Partial<Record<Resource, WorkItemResourceView>> =
	{
		[Resource.END_ENTITY]: {
			label: 'End Entity',
			detailsLabel: 'End Entity Details',
			workItemLabel: 'End Entity Approval',
			method: getEndEntity,
			listMethodName: 'GetEndEntityList',
			idField: 'id',
			schema: EndEntitySchema,
			dataKey: 'endEntity',
			resourceExists: (pending) => {
				if (!pending) return false;
				if (pending.$typeName === CreateEndEntityRequestSchema.typeName)
					return false;
				if (pending.$typeName === 'google.protobuf.BytesValue') {
					const data = getPendingJson(pending);
					if (data?.kind === 'otpki.enrollment.v1') return false;
				}
				if (pending.$typeName === EndEntitySchema.typeName) return true;
				if (pending.$typeName === UpdateEndEntityRequestSchema.typeName)
					return true;
				if (pending.$typeName === 'google.protobuf.BytesValue') {
					const data = getPendingJson(pending);
					if (data?.kind === 'otpki.end_entity.revocation.v1') return true;
				}
				return true;
			}
		},
		[Resource.CERTIFICATE_AUTHORITY]: {
			label: 'Certificate Authority',
			detailsLabel: 'Certificate Authority Details',
			workItemLabel: 'CA Approval',
			method: getCertificateAuthority,
			listMethodName: 'GetCertificateAuthorityList',
			idField: 'id',
			schema: CertificateAuthoritySchema,
			dataKey: 'certificateAuthority',
			resourceExists: () => true
		}
	};

export function getWorkItemResourceView(
	resource: Resource
): WorkItemResourceView | undefined {
	return WORKITEM_RESOURCE_VIEWS[resource];
}

function buildEndEntityUpdateMask(changedPaths: string[]) {
	const nameMap = new Map<string, string>();
	for (const field of EndEntitySchema.fields) {
		nameMap.set(field.jsonName || field.name, field.name);
	}

	const maskPaths = new Set<string>();
	for (const key of changedPaths) {
		const protoName = nameMap.get(key) ?? key;
		maskPaths.add(protoName);
		if (key.startsWith('providerConfig.')) {
			maskPaths.add('provider_config');
		}
	}

	if (maskPaths.size === 0) {
		for (const field of EndEntitySchema.fields) {
			maskPaths.add(field.name);
		}
	}

	return create(FieldMaskSchema, { paths: [...maskPaths] } as MessageInitShape<
		typeof FieldMaskSchema
	>);
}

function mergeEndEntityFromFormData(
	baseEndEntity: Message | undefined,
	formData: Record<string, unknown>,
	changedPaths: string[]
): Message {
	const baseJson: JsonObject = baseEndEntity
		? (toJson(
				EndEntitySchema,
				baseEndEntity as unknown as MessageShape<typeof EndEntitySchema>,
				{ registry }
			) as JsonObject)
		: {};

	const nameMap = new Map<string, string>();
	for (const field of EndEntitySchema.fields) {
		nameMap.set(field.jsonName || field.name, field.name);
	}

	let formJson: JsonObject;
	try {
		// formData is plain init data (or a message); create() normalizes it into
		// a real message so toJson() emits proper JSON, e.g. Any fields as
		// {'@type': ...} instead of raw {typeUrl, value} init shapes.
		formJson = toJson(
			EndEntitySchema,
			create(
				EndEntitySchema,
				formData as MessageInitShape<typeof EndEntitySchema>
			),
			{
				registry
			}
		) as JsonObject;
	} catch {
		formJson = formData as JsonObject;
	}

	const mergedJson: JsonObject = { ...baseJson };
	for (const key of changedPaths) {
		// Merge in jsonName space: baseJson/formJson keys are camelCase while
		// proto names are snake_case — mixing them produces duplicate fields
		// (providerConfig + provider_config) and fromJson fails. Nested paths
		// merge their whole top-level field.
		const topKey = key.split('.')[0];
		if (!nameMap.has(topKey)) continue;
		if (topKey in formJson) {
			mergedJson[topKey] = formJson[topKey];
		} else {
			delete mergedJson[topKey];
		}
	}

	return fromJson(EndEntitySchema, mergedJson, {
		ignoreUnknownFields: true,
		registry
	});
}

function endEntityFieldOptions(mode: 'create' | 'update'): FormOptions {
	const options = buildEndEntityFieldOptions(mode);
	return {
		...options,
		conditionsMap: {},
		exclude: ['status', 'remainingRequests', 'password'],
		extraFields: []
	};
}

function displayEndEntityFromPayload(
	payload: Message
): Record<string, unknown> | null {
	const endEntity = (payload as { endEntity?: Message }).endEntity;
	if (!endEntity) return null;
	return toJson(
		EndEntitySchema,
		endEntity as unknown as MessageShape<typeof EndEntitySchema>,
		{ registry }
	) as Record<string, unknown>;
}

function createEndEntityCreateEditor(): WorkItemEditor {
	return {
		typeName: CreateEndEntityRequestSchema.typeName,
		label: 'End Entity Creation',
		isEditable: true,
		formFieldSchema: EndEntitySchema,
		zodSchema: endEntityFormSchema,
		fieldOptions: () => endEntityFieldOptions('create'),
		initialValues: (payload) => {
			const request = payload as { endEntity?: Message };
			return request.endEntity;
		},
		repack: (payload, formData, changedPaths = []) => {
			const request = payload as { endEntity?: Message };
			const endEntity = mergeEndEntityFromFormData(
				request.endEntity,
				formData,
				changedPaths
			) as EndEntity;
			const requestEndEntity = request.endEntity as unknown as { id?: string };
			if (requestEndEntity?.id) endEntity.id = requestEndEntity.id;
			return anyPack(
				CreateEndEntityRequestSchema,
				create(CreateEndEntityRequestSchema, {
					endEntity
				} as unknown as MessageInitShape<typeof CreateEndEntityRequestSchema>)
			);
		},
		display: displayEndEntityFromPayload
	};
}

function createEndEntityUpdateEditor(): WorkItemEditor {
	return {
		typeName: UpdateEndEntityRequestSchema.typeName,
		label: 'End Entity Update',
		isEditable: true,
		formFieldSchema: EndEntitySchema,
		zodSchema: endEntityFormSchema,
		fieldOptions: () => endEntityFieldOptions('update'),
		initialValues: (payload) => {
			const request = payload as { endEntity?: Message };
			return request.endEntity;
		},
		repack: (payload, formData, changedPaths = []) => {
			const request = payload as { endEntity?: Message };
			const endEntity = mergeEndEntityFromFormData(
				request.endEntity,
				formData,
				changedPaths
			);
			return anyPack(
				UpdateEndEntityRequestSchema,
				create(UpdateEndEntityRequestSchema, {
					endEntity,
					updateMask: buildEndEntityUpdateMask(changedPaths)
				} as unknown as MessageInitShape<typeof UpdateEndEntityRequestSchema>)
			);
		},
		display: displayEndEntityFromPayload
	};
}

function packEnrollmentJson(
	endEntity: Message,
	enrollmentBase64: string | undefined,
	originalJson: Record<string, unknown>
): Any {
	// The approval payload stores proto binary (base64), matching
	// unmarshalApprovalPayload's proto.Unmarshal on the backend.
	const endEntityData = toBinary(
		EndEntitySchema,
		endEntity as MessageShape<typeof EndEntitySchema>
	);
	const endEntityBase64 = uint8ArrayToBase64(endEntityData);
	const nextJson: Record<string, unknown> = {
		kind: originalJson.kind,
		enrollment: enrollmentBase64 ?? '',
		end_entity: endEntityBase64,
		login_id: originalJson.login_id,
		protocol: originalJson.protocol
	};
	return packJsonIntoBytesValue(nextJson);
}

function createEnrollmentApprovalEditor(): WorkItemEditor {
	return {
		typeName: 'google.protobuf.BytesValue',
		label: 'Enrollment Approval',
		isEditable: true,
		formFieldSchema: EndEntitySchema,
		zodSchema: endEntityFormSchema,
		fieldOptions: () => endEntityFieldOptions('create'),
		initialValues: (payload) => {
			const data = getPendingJson(payload);
			if (!data) return undefined;
			const endEntityBase64 = data.end_entity as string | undefined;
			if (!endEntityBase64?.length) return undefined;
			const endEntityJson = protoToJsonDisplay(
				endEntityBase64,
				EndEntitySchema
			);
			if (!endEntityJson) return undefined;
			return fromJson(EndEntitySchema, endEntityJson as JsonObject, {
				ignoreUnknownFields: true,
				registry
			});
		},
		repack: (payload, formData, changedPaths = []) => {
			const data = getPendingJson(payload);
			if (!data) throw new Error('Invalid enrollment pending data');

			const enrollmentBase64 = data.enrollment as string | undefined;
			const endEntityBase64 = data.end_entity as string | undefined;

			let baseEndEntity: Message | undefined;
			if (endEntityBase64?.length) {
				const endEntityJson = protoToJsonDisplay(
					endEntityBase64,
					EndEntitySchema
				);
				if (endEntityJson) {
					baseEndEntity = fromJson(
						EndEntitySchema,
						endEntityJson as JsonObject,
						{
							ignoreUnknownFields: true,
							registry
						}
					);
				}
			}

			const endEntity = mergeEndEntityFromFormData(
				baseEndEntity,
				formData,
				changedPaths
			);
			return packEnrollmentJson(endEntity, enrollmentBase64, data);
		},
		display: (payload) => {
			const data = getPendingJson(payload);
			if (!data) return null;
			const result: Record<string, unknown> = {
				kind: data.kind,
				login_id: data.login_id,
				protocol: data.protocol
			};
			const eeJson = protoToJsonDisplay(
				data.end_entity as string,
				EndEntitySchema
			);
			if (eeJson) result.end_entity = eeJson;
			const enrollmentJson = protoToJsonDisplay(
				data.enrollment as string,
				EnrollmentRequestSchema
			);
			if (enrollmentJson) result.enrollment = enrollmentJson;
			return result;
		}
	};
}

const caApprovalConfig: JsonPayloadEditorConfig = {
	title: 'Certificate Authority Request',
	schema: z.object({
		reason: z.string().optional(),
		revokedAt: z.string().optional().or(z.literal('')),
		revokeIssuedCertificates: z.boolean().optional(),
		_operation: z.string().optional()
	}) as ZodValidationSchema,
	fields: [
		{
			key: 'reason',
			label: 'Reason',
			type: 'string',
			optional: true,
			showWhen: (values) => values._operation === 'revoke'
		},
		{
			key: 'revokedAt',
			label: 'Revoked At',
			type: 'datetime',
			optional: true,
			showWhen: (values) => values._operation === 'revoke'
		},
		{
			key: 'revokeIssuedCertificates',
			label: 'Revoke Issued Certificates',
			type: 'boolean',
			optional: true,
			showWhen: (values) => values._operation === 'revoke'
		}
	],
	initialData: (json) => ({
		reason: (json.reason as string) ?? '',
		revokedAt: json.revoked_at ? String(json.revoked_at) : '',
		revokeIssuedCertificates: Boolean(json.revoke_issued_certificates),
		_operation: String(json.operation ?? '')
	}),
	repack: (values, original) => {
		const next: Record<string, unknown> = {
			kind: 'otpki.certificate_authority.v1',
			operation: original.operation
		};
		if (next.operation === 'revoke') {
			next.reason = values.reason ?? '';
			next.revoked_at = formatTimestampString(values.revokedAt) ?? null;
			next.revoke_issued_certificates =
				values.revokeIssuedCertificates ?? false;
		}
		return packJsonIntoBytesValue(next);
	},
	display: (json) => ({
		kind: json.kind,
		operation: json.operation,
		reason: json.reason,
		revoked_at: json.revoked_at,
		revoke_issued_certificates: json.revoke_issued_certificates
	})
};

const eeRevocationConfig: JsonPayloadEditorConfig = {
	title: 'End Entity Revocation',
	schema: z.object({
		revocationReason: z.string().min(1, 'Revocation reason is required'),
		revokedAt: z.string().optional().or(z.literal(''))
	}) as ZodValidationSchema,
	fields: [
		{ key: 'revocationReason', label: 'Revocation Reason', type: 'string' },
		{
			key: 'revokedAt',
			label: 'Revoked At',
			type: 'datetime',
			optional: true
		}
	],
	initialData: (json) => ({
		revocationReason: (json.revocation_reason as string) ?? '',
		revokedAt: json.revoked_at ? String(json.revoked_at) : ''
	}),
	repack: (values) => {
		const next: Record<string, unknown> = {
			kind: 'otpki.end_entity.revocation.v1',
			revocation_reason: values.revocationReason ?? '',
			revoked_at: formatTimestampString(values.revokedAt) ?? null
		};
		return packJsonIntoBytesValue(next);
	},
	display: (json) => ({
		kind: json.kind,
		revocation_reason: json.revocation_reason,
		revoked_at: json.revoked_at
	})
};

function createCaApprovalEditor(payload: Message): WorkItemEditor {
	const data = getPendingJson(payload);
	const isRevocation = data?.operation === 'revoke';
	return {
		typeName: 'google.protobuf.BytesValue',
		label: isRevocation
			? 'Certificate Authority Revocation'
			: 'Certificate Authority Approval',
		isEditable: isRevocation,
		component: JsonPayloadEditor as unknown as Component<WorkItemEditProps>,
		componentProps: { config: caApprovalConfig },
		display: (p) => {
			const d = getPendingJson(p);
			if (!d) return null;
			return caApprovalConfig.display(d);
		}
	};
}

function createEERevocationEditor(): WorkItemEditor {
	return {
		typeName: 'google.protobuf.BytesValue',
		label: 'End Entity Revocation',
		isEditable: true,
		component: JsonPayloadEditor as unknown as Component<WorkItemEditProps>,
		componentProps: { config: eeRevocationConfig },
		display: (payload) => {
			const data = getPendingJson(payload);
			if (!data) return null;
			return eeRevocationConfig.display(data);
		}
	};
}

function identifyWorkItemEditor(
	payload: Message,
	_item: WorkItem
): WorkItemEditor | undefined {
	if (!payload) return undefined;

	if (payload.$typeName === CreateEndEntityRequestSchema.typeName) {
		return createEndEntityCreateEditor();
	}
	if (payload.$typeName === UpdateEndEntityRequestSchema.typeName) {
		return createEndEntityUpdateEditor();
	}
	if (payload.$typeName === EndEntitySchema.typeName) {
		return endEntityMutationEditor;
	}

	if (payload.$typeName === 'google.protobuf.BytesValue') {
		const parsed = parsePendingJson(payload);
		if (parsed.data?.kind === 'otpki.enrollment.v1') {
			return createEnrollmentApprovalEditor();
		}
		if (parsed.data?.kind === 'otpki.end_entity.revocation.v1') {
			return createEERevocationEditor();
		}
		if (parsed.data?.kind === 'otpki.certificate_authority.v1') {
			return createCaApprovalEditor(payload);
		}
	}

	return undefined;
}

export function getWorkItemEditor(
	payload: Message | null,
	item: WorkItem
): WorkItemEditor | undefined {
	return payload ? identifyWorkItemEditor(payload, item) : undefined;
}
