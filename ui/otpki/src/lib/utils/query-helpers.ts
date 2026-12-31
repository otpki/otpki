import { create, type MessageInitShape } from '@bufbuild/protobuf';

import {
	type Filter,
	type FilterGroup,
	FilterGroupSchema,
	FilterOperator,
	FilterSchema,
	type FilterValue,
	FilterValueSchema,
	LogicalOperator,
	type PaginationRequest,
	PaginationRequestSchema,
	type SortEntry,
	SortEntrySchema,
	SortOrder
} from '#proto/otpki/pgprotopaginate/v1/query_pb';

function sortEntry(init: MessageInitShape<typeof SortEntrySchema>): SortEntry {
	return create(SortEntrySchema, init);
}

// Pagination request message gen
export function paginationRequest(
	init: MessageInitShape<typeof PaginationRequestSchema>
): PaginationRequest {
	return create(PaginationRequestSchema, init);
}

// Pagination info for column/field info message gen
export function paginationInfoRequest(): PaginationRequest {
	return create(PaginationRequestSchema, {
		withPaginationInfoOnly: true
	});
}

// %like filter
export function ilikeFilter(column: string, searchValue: string): Filter {
	return create(FilterSchema, {
		column,
		operator: FilterOperator.ILIKE,
		values: [create(FilterValueSchema, { stringValue: `%${searchValue}%` })]
	});
}

// Equals filter
export function equalsFilter(
	column: string,
	value: string | number | bigint
): Filter {
	const filterValue =
		typeof value === 'string'
			? create(FilterValueSchema, { stringValue: value })
			: create(FilterValueSchema, { intValue: BigInt(value) });
	return create(FilterSchema, {
		column,
		operator: FilterOperator.EQUALS,
		values: [filterValue]
	});
}

export function inFilter(
	column: string,
	values: (string | number | bigint)[]
): Filter {
	return create(FilterSchema, {
		column,
		operator: FilterOperator.IN,
		values: values.map((v) =>
			typeof v === 'string'
				? create(FilterValueSchema, { stringValue: v })
				: create(FilterValueSchema, { intValue: BigInt(v) })
		)
	});
}

export function arrayContainsFilter(
	column: string,
	value: string | number | bigint
): Filter {
	const filterValue =
		typeof value === 'string'
			? create(FilterValueSchema, { stringValue: value })
			: create(FilterValueSchema, { intValue: BigInt(value) });
	return create(FilterSchema, {
		column,
		operator: FilterOperator.ARRAY_CONTAINS,
		values: [filterValue]
	});
}

// Filter group helpers
export function orFilterGroup(filters: Filter[]): FilterGroup {
	return create(FilterGroupSchema, {
		operator: LogicalOperator.OR,
		filters
	});
}

export function andFilterGroup(filters: Filter[]): FilterGroup {
	return create(FilterGroupSchema, {
		operator: LogicalOperator.AND,
		filters
	});
}

// Sort with simple asc/desc
export function sort(column: string, order: 'asc' | 'desc' = 'asc'): SortEntry {
	return sortEntry({
		column,
		order: order === 'desc' ? SortOrder.DESC : SortOrder.ASC
	});
}

// Get total count
export function getTotalCount(response: unknown): number {
	const r = response as { pagination?: { totalCount?: bigint } } | null;
	return Number(r?.pagination?.totalCount ?? 0);
}

export const noValueOperators = new Set([
	FilterOperator.IS_NULL,
	FilterOperator.IS_NOT_NULL,
	FilterOperator.IS_EMPTY,
	FilterOperator.IS_NOT_EMPTY
]);

export const multiValueOperators = new Set([
	FilterOperator.IN,
	FilterOperator.NOT_IN,
	FilterOperator.ARRAY_CONTAINS,
	FilterOperator.ARRAY_CONTAINED_BY,
	FilterOperator.ARRAY_OVERLAP,
	FilterOperator.JSON_ANY_EXISTS,
	FilterOperator.JSON_ALL_EXISTS
]);

export function filterValuesForOperator(
	operator: FilterOperator,
	values: FilterValue[]
): FilterValue[] {
	if (noValueOperators.has(operator)) return [];
	if (operator === FilterOperator.BETWEEN) return values.slice(0, 2);
	return multiValueOperators.has(operator) ? values : values.slice(0, 1);
}

export function isFilterComplete(
	filter: Pick<Filter, 'operator' | 'values'>
): boolean {
	const { operator, values } = filter;
	if (noValueOperators.has(operator)) return values.length === 0;
	if (operator === FilterOperator.BETWEEN) return values.length === 2;
	return multiValueOperators.has(operator)
		? values.length > 0
		: values.length === 1;
}
