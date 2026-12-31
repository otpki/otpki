import {
	create,
	type DescMessage,
	type DescMethodUnary,
	fromBinary,
	type Message,
	type MessageShape,
	toJson
} from '@bufbuild/protobuf';
import {
	type Any,
	anyPack,
	anyUnpack,
	type BytesValue,
	BytesValueSchema
} from '@bufbuild/protobuf/wkt';
import type { Component } from 'svelte';
import type { ZodValidationSchema } from 'sveltekit-superforms/adapters';

import { registry } from '#gen/registry';
import type { FormOptions } from '#lib/types/components/form.svelte';
import type { WorkItem } from '#proto/otpki/common/auth/v1/auth_pb';

export interface WorkItemEditProps {
	item: WorkItem;
	payload: Message;
	onSuccess: () => void;
	onCancel: () => void;
	[key: string]: unknown;
}

export interface JsonFieldConfig {
	key: string;
	label: string;
	type: 'string' | 'boolean' | 'datetime';
	optional?: boolean;
	showWhen?: (values: Record<string, unknown>) => boolean;
	description?: string;
}

export interface JsonPayloadEditorConfig {
	title: string;
	schema: ZodValidationSchema;
	fields: JsonFieldConfig[];
	initialData: (json: Record<string, unknown>) => Record<string, unknown>;
	repack: (
		values: Record<string, unknown>,
		original: Record<string, unknown>
	) => Any;
	display: (json: Record<string, unknown>) => Record<string, unknown>;
}

export interface WorkItemEditor {
	typeName: string;
	label: string;
	isEditable: boolean;
	// Custom edit component; if absent, a proto-based MutationForm is used
	component?: Component<WorkItemEditProps>;
	componentProps?: Record<string, unknown>;
	// Proto form fields
	formFieldSchema?: DescMessage;
	zodSchema?: import('sveltekit-superforms/adapters').ZodValidationSchema;
	fieldOptions?: (payload: Message, item: WorkItem) => FormOptions;
	initialValues?: (
		payload: Message,
		item: WorkItem
	) => Message | Record<string, unknown> | undefined;
	repack?: (
		payload: Message,
		formData: Record<string, unknown>,
		changedPaths?: string[]
	) => Any;
	display?: (
		payload: Message,
		item: WorkItem
	) => Record<string, unknown> | null;
}

export interface WorkItemResourceView {
	label: string;
	detailsLabel: string;
	workItemLabel: string;
	method: DescMethodUnary;
	listMethodName: string;
	idField: string;
	schema: DescMessage;
	dataKey: string;
	resourceExists?: (pending: Message | null, item: WorkItem) => boolean;
}

export function unpackWorkItemPendingData(
	pendingData: Any | undefined
): { message: Message; typeName: string } | null {
	if (!pendingData) return null;

	// Work items commonly pack JSON approval payloads in google.protobuf.BytesValue.
	const bytesValue = anyUnpack(pendingData, BytesValueSchema);
	if (bytesValue) {
		return { message: bytesValue, typeName: 'google.protobuf.BytesValue' };
	}

	// Proto request payloads (e.g. CreateEndEntityRequest, UpdateEndEntityRequest)
	// are looked up in the generated registry.
	const message = anyUnpack(pendingData, registry);
	if (!message) return null;
	return { message, typeName: message.$typeName as string };
}

function base64ToUint8Array(value: string | unknown): Uint8Array | undefined {
	if (typeof value !== 'string' || value.length === 0) return undefined;
	try {
		const binary = atob(value);
		const bytes = new Uint8Array(binary.length);
		for (let i = 0; i < binary.length; i++) {
			bytes[i] = binary.charCodeAt(i);
		}
		return bytes;
	} catch {
		return undefined;
	}
}

export function uint8ArrayToBase64(bytes: Uint8Array): string {
	let binary = '';
	for (let i = 0; i < bytes.length; i++) {
		binary += String.fromCharCode(bytes[i]);
	}
	return btoa(binary);
}

export function parseJsonFromBytesValue(
	payload: BytesValue | { value?: Uint8Array }
): Record<string, unknown> | null {
	const bytes = (payload as BytesValue).value;
	if (!bytes?.length) return null;
	try {
		const text = new TextDecoder().decode(bytes);
		return JSON.parse(text) as Record<string, unknown>;
	} catch {
		return null;
	}
}

export function packJsonIntoBytesValue(json: Record<string, unknown>): Any {
	const value = new TextEncoder().encode(JSON.stringify(json));
	const bytes = create(BytesValueSchema, {
		value
	} as unknown as import('@bufbuild/protobuf').MessageInitShape<
		typeof BytesValueSchema
	>);
	return anyPack(BytesValueSchema, bytes);
}

export function unpackProtoFromJson<T extends Message>(
	base64Value: string | Uint8Array | undefined,
	schema: DescMessage
): T | undefined {
	const bytes =
		typeof base64Value === 'string'
			? base64ToUint8Array(base64Value)
			: base64Value;
	if (!bytes?.length) return undefined;
	try {
		return fromBinary(schema, bytes) as T;
	} catch {
		return undefined;
	}
}

export function protoToJsonDisplay<T extends Message>(
	base64Value: string | Uint8Array | undefined,
	schema: DescMessage
): Record<string, unknown> | undefined {
	const msg = unpackProtoFromJson<T>(base64Value, schema);
	if (!msg) return undefined;
	return toJson(schema, msg, { registry }) as Record<string, unknown>;
}

export function parsePendingJson(payload: Message): {
	kind?: string;
	data: Record<string, unknown> | null;
} {
	if (payload.$typeName === 'google.protobuf.BytesValue') {
		const data = parseJsonFromBytesValue(payload as BytesValue);
		return { kind: data?.kind as string | undefined, data };
	}
	return { data: null };
}

export function rawPendingDisplay(
	message: Message
): Record<string, unknown> | null {
	if (message.$typeName === 'google.protobuf.BytesValue') {
		const data = parseJsonFromBytesValue(message as unknown as BytesValue);
		if (data) return data;
	}
	const schema = registry.getMessage(message.$typeName);
	if (!schema) return null;
	try {
		return toJson(schema, message as unknown as MessageShape<DescMessage>, {
			registry
		}) as Record<string, unknown>;
	} catch {
		return null;
	}
}

export function formatTimestampString(value: unknown): string | null {
	if (value == null || value === '') return null;
	const text = String(value);
	try {
		const date = new Date(text);
		if (isNaN(date.getTime())) return null;
		return date.toISOString();
	} catch {
		return null;
	}
}
