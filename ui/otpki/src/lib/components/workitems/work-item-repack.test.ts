import {
	create,
	fromJson,
	type JsonObject,
	type MessageInitShape,
	toBinary,
	toJson
} from '@bufbuild/protobuf';
import { anyUnpack } from '@bufbuild/protobuf/wkt';
import { describe, expect, it } from 'vitest';

import {
	type EndEntityConfigJson,
	EndEntityConfigSchema
} from '#gen/plugin-libs/x509/gen/otpki/public/plugin/certificate_authority/x509/v1/x509_pb';
import {
	packJsonIntoBytesValue,
	parseJsonFromBytesValue,
	uint8ArrayToBase64,
	unpackProtoFromJson
} from '#lib/components/workitem/pendingData';
import { getWorkItemEditor } from '#lib/components/workitem/workItemRegistry';
import { endEntityMutationEditor } from '#lib/components/workitems/endEntityPendingDataEditor';
import { registry } from '#lib/gen/registry';
import { WorkItemSchema } from '#proto/otpki/common/auth/v1/auth_pb';
import {
	type EndEntity,
	type EndEntityJson,
	EndEntitySchema
} from '#proto/otpki/common/core/end_entity/v1/end_entity_pb';
import { EnrollmentRequestSchema } from '#proto/otpki/common/core/enroller/v1/enroller_pb';
import { UpdateEndEntityRequestSchema } from '#proto/otpki/public/issuance/end_entity/v1/end_entity_pb';

const CONFIG_TYPE =
	'type.googleapis.com/otpki.public.plugin.certificate_authority.x509.v1.EndEntityConfig';

const baseEndEntity = fromJson(
	EndEntitySchema,
	{
		id: '018f0000-0000-7000-8000-000000000001',
		displayName: 'base',
		providerId: 'x509',
		providerConfig: {
			'@type': CONFIG_TYPE,
			subjectAlternativeNameAttributes: [
				{
					attributeType: 'SAN_ATTR_TYPE_DNS_NAME',
					attributeValue: 'base.com'
				}
			]
		}
	} as JsonObject,
	{ registry }
);

// Simulates transformedValues after messageToPlainData: plain object whose Any
// fields are {typeUrl, value: Uint8Array} init shapes.
const editedConfig = fromJson(
	EndEntityConfigSchema,
	{
		subjectAlternativeNameAttributes: [
			{
				attributeType: 'SAN_ATTR_TYPE_DNS_NAME',
				attributeValue: 'edited.com'
			}
		]
	} as JsonObject,
	{ registry }
);

const formData = {
	id: '018f0000-0000-7000-8000-000000000001',
	displayName: 'base',
	providerId: 'x509',
	providerConfig: {
		typeUrl: CONFIG_TYPE,
		value: toBinary(EndEntityConfigSchema, editedConfig)
	}
};

describe('work item EE repack', () => {
	it('endEntityMutationEditor keeps Any provider config', () => {
		const packed = endEntityMutationEditor.repack!(baseEndEntity, formData, [
			'providerConfig'
		]);
		const unpacked = anyUnpack(packed, registry);
		const json = toJson(EndEntitySchema, unpacked as EndEntity, {
			registry
		}) as unknown as EndEntityJson;
		const pc = json.providerConfig as unknown as {
			'@type': string;
		} & EndEntityConfigJson;
		expect(pc['@type']).toBe(CONFIG_TYPE);
		expect(pc.subjectAlternativeNameAttributes?.[0]?.attributeValue).toBe(
			'edited.com'
		);
	});

	it('enrollment approval editor repacks end_entity as proto binary', () => {
		// The backend approval payload keeps end_entity as base64 proto binary;
		// unmarshalApprovalPayload proto.Unmarshals it, so a JSON encoding
		// surfaces as "invalid wire format" on approve.
		const payloadJson = {
			kind: 'otpki.enrollment.v1',
			enrollment: uint8ArrayToBase64(
				toBinary(EnrollmentRequestSchema, create(EnrollmentRequestSchema, {}))
			),
			end_entity: uint8ArrayToBase64(toBinary(EndEntitySchema, baseEndEntity)),
			protocol: 1
		};
		const payload = anyUnpack(
			packJsonIntoBytesValue(payloadJson),
			registry
		) as never;
		const editor = getWorkItemEditor(
			payload,
			create(WorkItemSchema, {}) as never
		);
		expect(editor?.label).toBe('Enrollment Approval');

		const repacked = editor!.repack!(payload, formData, ['displayName']);
		const repackedBytes = anyUnpack(repacked, registry);
		const repackedJson = parseJsonFromBytesValue(repackedBytes as never);
		expect(repackedJson?.kind).toBe('otpki.enrollment.v1');

		const ee = unpackProtoFromJson<EndEntity>(
			repackedJson?.end_entity as string,
			EndEntitySchema
		);
		expect(ee?.displayName).toBe('base');
		const eeJson = toJson(EndEntitySchema, ee as EndEntity, {
			registry
		}) as unknown as EndEntityJson;
		const pc = eeJson.providerConfig as unknown as {
			'@type': string;
		} & EndEntityConfigJson;
		expect(pc['@type']).toBe(CONFIG_TYPE);
	});

	it('update editor merges providerConfig without duplicate-key failure', () => {
		const payload = create(UpdateEndEntityRequestSchema, {
			endEntity: baseEndEntity,
			updateMask: { paths: ['display_name'] }
		} as unknown as MessageInitShape<typeof UpdateEndEntityRequestSchema>);
		// getWorkItemEditor receives the already-unpacked pending-data message
		const editor = getWorkItemEditor(
			payload,
			create(WorkItemSchema, {}) as never
		);
		expect(editor).toBeDefined();
		const repacked = editor!.repack!(payload, formData, [
			'providerConfig',
			'providerConfig.subjectAlternativeNameAttributes'
		]);
		const unpacked = anyUnpack(repacked, registry) as {
			endEntity?: unknown;
		};
		const json = toJson(EndEntitySchema, unpacked.endEntity as EndEntity, {
			registry
		}) as unknown as EndEntityJson;
		const pc = json.providerConfig as unknown as {
			'@type': string;
		} & EndEntityConfigJson;
		expect(pc['@type']).toBe(CONFIG_TYPE);
		expect(pc.subjectAlternativeNameAttributes?.[0]?.attributeValue).toBe(
			'edited.com'
		);
	});
});
