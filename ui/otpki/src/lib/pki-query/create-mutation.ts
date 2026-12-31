import type {
	DescMessage,
	DescMethodUnary,
	MessageInitShape,
	MessageShape
} from '@bufbuild/protobuf';
import type { ConnectError } from '@connectrpc/connect';
import { callUnaryMethod } from '@connectrpc/connect-query';
import type {
	CreateMutationOptions as TSCreateMutationOptions,
	CreateMutationResult
} from '@tanstack/svelte-query';
import { createMutation as tsCreateMutation } from '@tanstack/svelte-query';

import { getTransport } from '#lib/pki-query/transport';

export type CreateMutationOptions<
	I extends DescMessage,
	O extends DescMessage,
	Ctx = unknown
> = TSCreateMutationOptions<
	MessageShape<O>,
	ConnectError,
	MessageInitShape<I>,
	Ctx
>;

export function createMutation<
	I extends DescMessage,
	O extends DescMessage,
	Ctx = unknown
>(
	schema: DescMethodUnary<I, O>,
	queryOptions: CreateMutationOptions<I, O, Ctx> = {}
): CreateMutationResult<
	MessageShape<O>,
	ConnectError,
	MessageInitShape<I>,
	Ctx
> {
	// Get transport from context
	const transport = getTransport();

	// Define the mutation function directly - no useCallback needed in Svelte
	const mutationFn = async (input: MessageInitShape<I>) =>
		callUnaryMethod(transport, schema, input);

	return tsCreateMutation(() => ({
		...queryOptions,
		mutationFn
	}));
}
