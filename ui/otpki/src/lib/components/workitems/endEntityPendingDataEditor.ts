import {
	create,
	fromJson,
	type JsonObject,
	type Message,
	type MessageInitShape,
	toJson
} from '@bufbuild/protobuf';
import { anyPack } from '@bufbuild/protobuf/wkt';

import { registry } from '#gen/registry';
import { buildEndEntityFieldOptions } from '#lib/components/forms/endEntityFieldOptions';
import type { WorkItemEditor } from '#lib/components/workitem/pendingData';
import { endEntityFormSchema } from '#lib/types/schemas/endEntityFormSchema';
import {
	type EndEntity,
	EndEntitySchema
} from '#proto/otpki/common/core/end_entity/v1/end_entity_pb';

export const endEntityMutationEditor: WorkItemEditor = {
	typeName: EndEntitySchema.typeName,
	label: 'End Entity Update',
	isEditable: true,
	formFieldSchema: EndEntitySchema,
	zodSchema: endEntityFormSchema,
	fieldOptions() {
		const options = buildEndEntityFieldOptions('update');
		return {
			...options,
			conditionsMap: {},
			exclude: ['status', 'remainingRequests', 'password'],
			extraFields: []
		};
	},
	initialValues(payload: Message) {
		return payload as EndEntity;
	},
	display(payload: Message) {
		return toJson(EndEntitySchema, payload as EndEntity, {
			registry
		}) as Record<string, unknown>;
	},
	repack(
		payload: Message,
		formData: Record<string, unknown>,
		changedPaths: string[] = []
	) {
		const endEntity = payload as EndEntity;

		// Unedited fields keep their original pending values
		const baseJson: JsonObject = endEntity
			? (toJson(EndEntitySchema, endEntity, {
					registry
				}) as JsonObject)
			: {};
		let formJson: JsonObject;
		try {
			// create() normalizes plain init data into a real message so toJson()
			// emits proper JSON, e.g. Any fields as {'@type': ...}.
			formJson = toJson(
				EndEntitySchema,
				create(
					EndEntitySchema,
					formData as MessageInitShape<typeof EndEntitySchema>
				),
				{ registry }
			) as JsonObject;
		} catch {
			formJson = formData as JsonObject;
		}

		const nameMap = new Map<string, string>();
		for (const field of EndEntitySchema.fields) {
			nameMap.set(field.jsonName || field.name, field.name);
		}

		// Only user edits touch the payload, conditions can't leak in
		const mergedJson: JsonObject = { ...baseJson };
		for (const key of changedPaths) {
			const topKey = key.split('.')[0];
			if (!nameMap.has(topKey)) continue;
			if (topKey in formJson) {
				mergedJson[topKey] = formJson[topKey];
			} else {
				delete mergedJson[topKey];
			}
		}

		const updated = fromJson(EndEntitySchema, mergedJson, {
			ignoreUnknownFields: true,
			registry
		});
		// Pending data on work items is the EndEntity itself.
		const packed = create(EndEntitySchema, updated);
		return anyPack(EndEntitySchema, packed);
	}
};
