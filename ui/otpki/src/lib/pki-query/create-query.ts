import type {
	DescMessage,
	DescMethodUnary,
	MessageInitShape,
	MessageShape
} from '@bufbuild/protobuf';
import { type ConnectError } from '@connectrpc/connect';
import { type ConnectQueryKey } from '@connectrpc/connect-query';
import { createQueryOptions } from '@connectrpc/connect-query';
import type {
	CreateQueryOptions as TanStackCreateQueryOptions,
	SkipToken
} from '@tanstack/svelte-query';
import {
	createQueries as tsCreateQueries,
	createQuery as tsCreateQuery,
	type CreateQueryResult
} from '@tanstack/svelte-query';

import { getTransport } from '#lib/pki-query/transport';

export type CreateQueryOptions<
	O extends DescMessage,
	SelectOutData = MessageShape<O>
> = Omit<
	TanStackCreateQueryOptions<
		MessageShape<O>,
		ConnectError,
		SelectOutData,
		ConnectQueryKey<O>
	>,
	'queryFn' | 'queryKey'
>;

type MaybeAccessor<T> = T | (() => T);

function resolveValue<T>(value: MaybeAccessor<T>): T {
	return typeof value === 'function' ? (value as () => T)() : value;
}

export function createQuery<
	I extends DescMessage,
	O extends DescMessage,
	SelectOutData = MessageShape<O>
>(
	schema: MaybeAccessor<DescMethodUnary<I, O>>,
	input: MaybeAccessor<SkipToken | MessageInitShape<I> | undefined>,
	queryOptions: MaybeAccessor<CreateQueryOptions<O, SelectOutData>> = {}
): CreateQueryResult<SelectOutData, ConnectError> {
	const transport = getTransport();
	return tsCreateQuery(() => {
		const baseOptions = createQueryOptions(
			resolveValue(schema),
			resolveValue(input),
			{
				transport
			}
		);
		return {
			...baseOptions,
			...resolveValue(queryOptions)
		};
	});
}

export interface CreateQueriesConfig<
	I extends DescMessage,
	O extends DescMessage,
	SelectOutData = MessageShape<O>
> {
	schema: DescMethodUnary<I, O>;
	input?: SkipToken | MessageInitShape<I>;
	options?: Omit<CreateQueryOptions<O, SelectOutData>, 'transport'>;
}

export function createQueries<
	I extends DescMessage = DescMessage,
	O extends DescMessage = DescMessage,
	SelectOutData = MessageShape<O>
>(
	queriesConfig: MaybeAccessor<CreateQueriesConfig<I, O, SelectOutData>[]>,
	sharedOptions: CreateQueryOptions<O, SelectOutData>
) {
	const transport = getTransport();
	return tsCreateQueries(() => ({
		queries: resolveValue(queriesConfig).map(
			({ schema, input, options = {} }) => {
				const baseOptions = createQueryOptions(schema, input, {
					transport
				});

				return {
					...baseOptions,
					...sharedOptions,
					...options
				};
			}
		)
	}));
}
