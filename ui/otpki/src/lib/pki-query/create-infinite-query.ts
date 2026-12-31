import type {
	DescMessage,
	DescMethodUnary,
	MessageInitShape,
	MessageShape
} from '@bufbuild/protobuf';
import type { ConnectError } from '@connectrpc/connect';
import type {
	ConnectInfiniteQueryOptions,
	ConnectQueryKey,
	MessageInitWithPageParam,
	MessagePageParamKey,
	MessagePageParamValue
} from '@connectrpc/connect-query';
import { createInfiniteQueryOptions } from '@connectrpc/connect-query';
import type {
	CreateInfiniteQueryOptions as TSCreateInfiniteQueryOptions,
	CreateInfiniteQueryResult,
	InfiniteData,
	SkipToken
} from '@tanstack/svelte-query';
import { createInfiniteQuery as tsCreateInfiniteQuery } from '@tanstack/svelte-query';

import { getTransport } from '#lib/pki-query/transport';

export type CreateInfiniteQueryOptions<
	I extends DescMessage,
	O extends DescMessage,
	ParamKey extends MessagePageParamKey<MessageInitShape<I>>
> = Omit<
	TSCreateInfiniteQueryOptions<
		MessageShape<O>,
		ConnectError,
		InfiniteData<MessageShape<O>>,
		ConnectQueryKey<O>,
		MessagePageParamValue<MessageInitShape<I>, ParamKey>
	>,
	'getNextPageParam' | 'initialPageParam' | 'queryFn' | 'queryKey'
> &
	ConnectInfiniteQueryOptions<I, O, ParamKey>;

export function createInfiniteQuery<
	I extends DescMessage,
	O extends DescMessage,
	const ParamKey extends MessagePageParamKey<MessageInitShape<I>>
>(
	schema: DescMethodUnary<I, O>,
	input: SkipToken | MessageInitWithPageParam<MessageInitShape<I>, ParamKey>,
	{
		pageParamKey,
		getNextPageParam,
		...queryOptions
	}: CreateInfiniteQueryOptions<I, O, ParamKey>
): CreateInfiniteQueryResult<InfiniteData<MessageShape<O>>, ConnectError> {
	const transport = getTransport();
	const baseOptions = createInfiniteQueryOptions(schema, input, {
		transport,
		getNextPageParam,
		pageParamKey
	});
	return tsCreateInfiniteQuery(() => ({
		...baseOptions,
		...queryOptions
	}));
}
