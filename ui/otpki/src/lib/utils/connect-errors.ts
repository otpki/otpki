import { Code, ConnectError } from '@connectrpc/connect';

export interface FieldError {
	field: string;
	message: string;
}

export interface ParsedError {
	code: Code;
	cause: string;
	message: string;
	fieldErrors: FieldError[];
	isValidation: boolean;
}

// Parses structured connect-error
export function parseConnectError(error: unknown): ParsedError {
	const connectError = ConnectError.from(error);
	const fieldErrors: FieldError[] = [];
	let isValidation = false;

	// Check headers for validation error
	if (connectError.metadata) {
		const errorType = connectError.metadata.get('x-error-type');
		isValidation = errorType === 'validation';

		// Using format server-side : x-validation-error-{field}={message}
		connectError.metadata.forEach((value, key) => {
			if (key.startsWith('x-validation-error-')) {
				const field = key.substring('x-validation-error-'.length);
				fieldErrors.push({
					field: field,
					message: value
				});
			}
		});
	}

	return {
		code: connectError.code,
		cause: typeof connectError.cause === 'string' ? connectError.cause : '',
		message: connectError.rawMessage || connectError.message,
		fieldErrors,
		isValidation
	};
}

// Surfaces server public msgs
export function getPubErrorMessage(parsed: ParsedError): string {
	const message = parsed.message.trim();
	if (message.length > 0) {
		return message.charAt(0).toUpperCase() + message.slice(1);
	}
	return getErrorMessage(parsed);
}

// Fallbacks
export function getErrorMessage(parsed: ParsedError): string {
	const errInfoRaw = parsed.cause !== '' ? parsed.cause : parsed.message;
	const errInfo =
		typeof errInfoRaw === 'string' ? errInfoRaw : String(errInfoRaw ?? '');
	const displayedErr =
		errInfo.length > 0
			? errInfo.charAt(0).toUpperCase() + errInfo.slice(1)
			: '';
	switch (parsed.code) {
		case Code.InvalidArgument:
			return `Invalid input provided: ${displayedErr}`;
		case Code.NotFound:
			return displayedErr || 'Resource not found';
		case Code.AlreadyExists:
			return displayedErr || 'Resource already exists';
		case Code.PermissionDenied:
			return 'You do not have permission to perform this action';
		case Code.Unauthenticated:
			return 'Authentication required';
		case Code.ResourceExhausted:
			return 'Resource limit exceeded';
		case Code.FailedPrecondition:
			return 'Operation prerequisites not met';
		case Code.Aborted:
			return 'Operation was aborted';
		case Code.OutOfRange:
			return 'Value out of valid range';
		case Code.Unimplemented:
			return 'Feature not implemented';
		case Code.Internal:
			return `An internal server error occurred: ${displayedErr}`;
		case Code.Unavailable:
			return 'Service temporarily unavailable. Please try again later.';
		case Code.DataLoss:
			return 'Critical data loss detected. Please contact support.';
		default:
			console.log(displayedErr);
			return 'An unexpected error occurred';
	}
}
