/** Typed binary data must use base64 in protobuf JSON, existing strings retain their semantics. */
export function protobufBytesJSON(value: Uint8Array): string;
export function protobufBytesJSON<T>(value: T): T;
export function protobufBytesJSON<T>(value: T): T | string {
	if (!(value instanceof Uint8Array)) return value;
	let binary = '';
	for (const byte of value) binary += String.fromCharCode(byte);
	return btoa(binary);
}
