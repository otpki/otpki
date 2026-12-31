<script lang="ts">
	import type { DescEnum } from '@bufbuild/protobuf';
	import { create } from '@bufbuild/protobuf';
	import { timestampFromDate } from '@bufbuild/protobuf/wkt';
	import {
		CalendarDate,
		DateFormatter,
		type DateValue,
		getLocalTimeZone
	} from '@internationalized/date';
	import {
		CalendarIcon,
		ChevronDownIcon,
		ListFilter,
		PlusIcon,
		XIcon
	} from '@lucide/svelte';
	import _ from 'lodash';
	import { type Snippet, untrack } from 'svelte';

	import Combobox from '#lib/components/form/Combobox.svelte';
	import { Button } from '#lib/components/shadcn/ui/button';
	import * as Calendar from '#lib/components/shadcn/ui/calendar';
	import { Input } from '#lib/components/shadcn/ui/input';
	import * as Popover from '#lib/components/shadcn/ui/popover';
	import * as Select from '#lib/components/shadcn/ui/select';
	import { noValueOperators } from '#lib/pki-query';
	import type { ColumnConfig } from '#lib/types/components/table.svelte';
	import {
		type DerivedFieldType,
		deriveFieldType,
		formatFieldLabel,
		getEnumOptions
	} from '#lib/utils/protobuf-forms';
	import {
		filterValuesForOperator,
		isFilterComplete,
		multiValueOperators
	} from '#lib/utils/query-helpers';
	import { cn } from '#lib/utils/shadcn';
	import {
		type Filter,
		type FilterGroup,
		FilterGroupSchema,
		FilterOperator,
		FilterSchema,
		type FilterValue,
		FilterValueSchema,
		LogicalOperator,
		type PaginationInfoEntry
	} from '#proto/otpki/pgprotopaginate/v1/query_pb';
	import { page } from '$app/state';

	import JSONFilterBuilder from './JSONFilterBuilder.svelte';

	// Field info derived from pb field descriptor
	interface FieldInfo {
		fieldType: DerivedFieldType;
		enumOptions?: Record<string, string>; // label -> value mapping from getEnumOptions
		enumDescriptor?: DescEnum;
		isRepeated: boolean;
		label: string;
	}

	// UI tracking wrapper for Filter
	interface TrackedFilter {
		id: string;
		filter: Filter;
	}

	// UI tracking wrapper for FilterGroup
	interface TrackedFilterGroup {
		id: string;
		group: FilterGroup;
	}

	interface Props {
		columns: ColumnConfig[];
		paginationInfoColumns: PaginationInfoEntry[];
		filters: Filter[];
		filterGroups: FilterGroup[];
		onFiltersChange: (filters: Filter[]) => void;
		onFilterGroupsChange: (filterGroups: FilterGroup[]) => void;
		addButtonArea?: Snippet<
			[addFilter: () => void, addFilterGroup: () => void, canAdd: boolean]
		>;
	}

	let {
		columns,
		paginationInfoColumns,
		filters = [],
		filterGroups = [],
		onFiltersChange,
		onFilterGroupsChange,
		addButtonArea
	}: Props = $props();

	const df = new DateFormatter('en-US', { dateStyle: 'long' });

	// Operator display names
	const operatorLabels: Record<FilterOperator, string> = {
		[FilterOperator.UNSPECIFIED]: 'Select...',
		[FilterOperator.EQUALS]: 'Equals',
		[FilterOperator.NOT_EQUALS]: 'Not Equals',
		[FilterOperator.GREATER_THAN]: 'Greater Than',
		[FilterOperator.GREATER_THAN_OR_EQUAL]: 'Greater Than or Equal',
		[FilterOperator.LESS_THAN]: 'Less Than',
		[FilterOperator.LESS_THAN_OR_EQUAL]: 'Less Than or Equal',
		[FilterOperator.BETWEEN]: 'Between',
		[FilterOperator.IN]: 'In',
		[FilterOperator.NOT_IN]: 'Not In',
		[FilterOperator.LIKE]: 'Like',
		[FilterOperator.ILIKE]: 'Contains',
		[FilterOperator.IS_NULL]: 'Is Null',
		[FilterOperator.IS_NOT_NULL]: 'Is Not Null',
		[FilterOperator.IS_EMPTY]: 'Is Empty',
		[FilterOperator.IS_NOT_EMPTY]: 'Is Not Empty',
		[FilterOperator.JSON_CONTAINS]: 'JSON Contains',
		[FilterOperator.JSON_EXISTS]: 'JSON Key Exists',
		[FilterOperator.JSON_ANY_EXISTS]: 'JSON Any Key Exists',
		[FilterOperator.JSON_ALL_EXISTS]: 'JSON All Keys Exist',
		[FilterOperator.JSON_PATH]: 'JSON Path Match',
		[FilterOperator.ARRAY_CONTAINS]: 'Array Contains',
		[FilterOperator.ARRAY_CONTAINED_BY]: 'Array Contained By',
		[FilterOperator.ARRAY_OVERLAP]: 'Array Overlaps'
	};

	// Logical operator display names
	const logicalOperatorLabels: Record<number, string> = {
		[LogicalOperator.UNSPECIFIED]: 'Select...',
		[LogicalOperator.AND]: 'AND',
		[LogicalOperator.OR]: 'OR'
	};

	// Operators that need two values
	const twoValueOperators = new Set([FilterOperator.BETWEEN]);

	// JSON operators that need string input
	const jsonOperators = new Set([
		FilterOperator.JSON_CONTAINS,
		FilterOperator.JSON_EXISTS,
		FilterOperator.JSON_ANY_EXISTS,
		FilterOperator.JSON_ALL_EXISTS,
		FilterOperator.JSON_PATH
	]);

	// Build field info from column's pb descriptor
	function buildFieldInfo(col: ColumnConfig): FieldInfo {
		const field = col.fieldDescriptor;

		// Fallback when no field descriptor available
		if (!field) {
			return {
				fieldType: 'string',
				isRepeated: false,
				label: col.header || formatFieldLabel(col.key)
			};
		}

		const fieldType = deriveFieldType(field);
		const isRepeated = field.fieldKind === 'list';

		const info: FieldInfo = {
			fieldType,
			isRepeated,
			label: col.header || formatFieldLabel(field.name)
		};

		// For enum options
		if (fieldType === 'enum' && field.enum) {
			info.enumOptions = getEnumOptions(field.enum);
			info.enumDescriptor = field.enum;
		}
		// For list of enums
		if (field.fieldKind === 'list' && field.listKind === 'enum' && field.enum) {
			info.fieldType = 'enum';
			info.enumOptions = getEnumOptions(field.enum);
			info.enumDescriptor = field.enum;
		}

		return info;
	}

	// Get field info from column's field descriptor
	function getFieldInfo(columnName: string): FieldInfo {
		const col = columns.find(
			(c) => c.sortKey === columnName || c.key === columnName
		);
		if (col) {
			return buildFieldInfo(col);
		}
		// Fallback
		return {
			fieldType: 'string',
			isRepeated: false,
			label: formatFieldLabel(columnName)
		};
	}

	// Column ordering function
	function setOrder(a: ColumnConfig | undefined, b: ColumnConfig | undefined) {
		if (a?.position !== undefined && b?.position !== undefined) {
			return a.position - b.position;
		}
		if (a?.position !== undefined) return -1;
		if (b?.position !== undefined) return 1;
		return 0;
	}

	// Ordered filterable columns matching table column order
	const orderedFilterableColumns = $derived(
		_.uniqBy(
			[...columns]
				.sort(setOrder)
				.map((col) => {
					const paginationInfo = paginationInfoColumns.find(
						(p) => p.filterable && p.column === col.sortKey
					);
					if (!paginationInfo) return null;

					const fieldInfo = buildFieldInfo(col);
					return {
						paginationInfo,
						columnConfig: col,
						fieldInfo,
						label: col.header || fieldInfo.label,
						column: paginationInfo.column
					};
				})
				.filter((x) => x !== null),
			'column'
		)
	);

	// Get allowed operators for a field type
	function getAllowedOperators(
		columnName: string,
		paginationInfo: PaginationInfoEntry
	): FilterOperator[] {
		// Use API ops if queried
		if (paginationInfo.allowedFilterOperators?.length > 0) {
			return paginationInfo.allowedFilterOperators;
		}

		const fieldInfo = getFieldInfo(columnName);

		if (fieldInfo.isRepeated) {
			return [
				FilterOperator.JSON_CONTAINS,
				FilterOperator.JSON_EXISTS,
				FilterOperator.JSON_ANY_EXISTS,
				FilterOperator.JSON_ALL_EXISTS,
				FilterOperator.JSON_PATH,
				FilterOperator.ARRAY_CONTAINS,
				FilterOperator.ARRAY_CONTAINED_BY,
				FilterOperator.ARRAY_OVERLAP,
				FilterOperator.IS_EMPTY,
				FilterOperator.IS_NOT_EMPTY,
				FilterOperator.IS_NULL,
				FilterOperator.IS_NOT_NULL
			];
		}

		switch (fieldInfo.fieldType) {
			case 'string':
				return [
					FilterOperator.ILIKE,
					FilterOperator.EQUALS,
					FilterOperator.NOT_EQUALS,
					FilterOperator.LIKE,
					FilterOperator.IN,
					FilterOperator.NOT_IN,
					FilterOperator.IS_EMPTY,
					FilterOperator.IS_NOT_EMPTY,
					FilterOperator.IS_NULL,
					FilterOperator.IS_NOT_NULL
				];
			case 'int':
			case 'double':
				return [
					FilterOperator.EQUALS,
					FilterOperator.NOT_EQUALS,
					FilterOperator.GREATER_THAN,
					FilterOperator.GREATER_THAN_OR_EQUAL,
					FilterOperator.LESS_THAN,
					FilterOperator.LESS_THAN_OR_EQUAL,
					FilterOperator.BETWEEN,
					FilterOperator.IN,
					FilterOperator.NOT_IN,
					FilterOperator.IS_NULL,
					FilterOperator.IS_NOT_NULL
				];
			case 'enum':
				return [
					FilterOperator.EQUALS,
					FilterOperator.NOT_EQUALS,
					FilterOperator.IN,
					FilterOperator.NOT_IN,
					FilterOperator.IS_EMPTY,
					FilterOperator.IS_NOT_EMPTY,
					FilterOperator.IS_NULL,
					FilterOperator.IS_NOT_NULL
				];
			case 'bool':
				return [
					FilterOperator.EQUALS,
					FilterOperator.IS_NULL,
					FilterOperator.IS_NOT_NULL
				];
			case 'timestamp':
				return [
					FilterOperator.EQUALS,
					FilterOperator.NOT_EQUALS,
					FilterOperator.GREATER_THAN,
					FilterOperator.GREATER_THAN_OR_EQUAL,
					FilterOperator.LESS_THAN,
					FilterOperator.LESS_THAN_OR_EQUAL,
					FilterOperator.BETWEEN,
					FilterOperator.IS_NULL,
					FilterOperator.IS_NOT_NULL
				];
			case 'duration':
				return [
					FilterOperator.EQUALS,
					FilterOperator.NOT_EQUALS,
					FilterOperator.GREATER_THAN,
					FilterOperator.LESS_THAN,
					FilterOperator.IS_NULL,
					FilterOperator.IS_NOT_NULL
				];
			default:
				return [
					FilterOperator.EQUALS,
					FilterOperator.NOT_EQUALS,
					FilterOperator.IS_EMPTY,
					FilterOperator.IS_NOT_EMPTY,
					FilterOperator.IS_NULL,
					FilterOperator.IS_NOT_NULL
				];
		}
	}

	// Internal tracked filters with IDs for UI iteration
	let trackedFilters = $state<TrackedFilter[]>(
		filters.map((f) => ({ id: crypto.randomUUID(), filter: f }))
	);

	// Internal tracked filter groups with IDs for UI iteration
	let trackedFilterGroups = $state<TrackedFilterGroup[]>(
		filterGroups.map((g) => ({ id: crypto.randomUUID(), group: g }))
	);

	// Sync tracked filters when external filters change
	$effect(() => {
		const externalColumns = filters.map((f) => f.column).join(',');
		const internalFilters = untrack(() =>
			trackedFilters.map((tf) => tf.filter.column)
		);
		const internalColumns = internalFilters.join(',');
		if (
			externalColumns !== internalColumns ||
			filters.length !== internalFilters.length
		) {
			trackedFilters = filters.map((f) => ({
				id: crypto.randomUUID(),
				filter: f
			}));
		}
	});

	// Sync tracked filter groups when external filter groups change
	$effect(() => {
		const externalOps = filterGroups.map((g) => g.operator).join(',');
		const internalGroups = untrack(() =>
			trackedFilterGroups.map((tg) => tg.group.operator)
		);
		const internalOps = internalGroups.join(',');
		if (
			externalOps !== internalOps ||
			filterGroups.length !== internalGroups.length
		) {
			trackedFilterGroups = filterGroups.map((g) => ({
				id: crypto.randomUUID(),
				group: g
			}));
		}
	});

	// URL derived filter handler
	// TODO: Split + parse multi val inputs, like IN's NOT IN's, etc.
	let urlFilterApplied = $state(false);
	$effect(() => {
		if (orderedFilterableColumns.length < 1 || urlFilterApplied) {
			return;
		}
		const trackedFilters = [];
		// Filter query param must contain triplets of col, op, val indexed with a postfix
		// Postfix is empty for 0, and multiple triplets must be sequential starting at the 0th (empty)
		for (let i = 0; i < 10; i++) {
			const iChar = i === 0 ? '' : `${i}`;
			const col = page.url.searchParams.get('col' + iChar);
			const op = page.url.searchParams.get('op' + iChar);
			const val = page.url.searchParams.get('val' + iChar);
			if (col == null || op == null || val == null) {
				break; // Sequence ends if any key is missing
			}
			const targetColumn = orderedFilterableColumns.find(
				(c) => c?.column === col
			);
			if (targetColumn) {
				// Default equals / string type
				const operator =
					FilterOperator[op as keyof typeof FilterOperator] ??
					FilterOperator.EQUALS;
				let filterValue: FilterValue;
				switch (targetColumn.fieldInfo.fieldType) {
					case 'enum':
					case 'int':
						filterValue = createIntValue(val);
						break;
					case 'double':
						filterValue = createDoubleValue(val);
						break;
					default:
						filterValue = createStringValue(val);
				}

				const newFilter = create(FilterSchema, {
					column: col,
					operator,
					values: [filterValue]
				});
				trackedFilters.push({ id: crypto.randomUUID(), filter: newFilter });
			}
		}
		if (trackedFilters.length) {
			const filters = trackedFilters.map((f) => f.filter);
			urlFilterApplied = true;
			onFiltersChange(filters);
		}
	});

	// Create a new Filter
	function createNewFilter(
		columnName: string,
		operator: FilterOperator
	): Filter {
		return create(FilterSchema, {
			column: columnName,
			operator,
			values: []
		});
	}

	// Helper to apply padding to LIKE/ILIKE values
	function applyPaddingToFilter(filter: Filter): Filter {
		if (
			filter.operator === FilterOperator.LIKE ||
			filter.operator === FilterOperator.ILIKE
		) {
			return create(FilterSchema, {
				column: filter.column,
				operator: filter.operator,
				values: filter.values.map((fv) => {
					if (fv.stringValue) {
						return create(FilterValueSchema, {
							stringValue: `%${fv.stringValue}%`
						});
					}
					return fv;
				})
			});
		}
		return filter;
	}

	// Emit filter changes
	function emitChanges() {
		if (!trackedFilters.every((tf) => isFilterComplete(tf.filter))) return;
		const filtersToEmit = trackedFilters.map((tf) =>
			applyPaddingToFilter(create(FilterSchema, tf.filter))
		);
		onFiltersChange(filtersToEmit);
	}

	// Emit filter group changes
	function emitFilterGroupChanges() {
		if (
			!trackedFilterGroups.every((tg) =>
				tg.group.filters.every(isFilterComplete)
			)
		)
			return;
		const filterGroupsToEmit = trackedFilterGroups.map((tg) =>
			create(FilterGroupSchema, {
				operator: tg.group.operator,
				filters: tg.group.filters.map((f) => applyPaddingToFilter(f))
			})
		);
		onFilterGroupsChange(filterGroupsToEmit);
	}

	// Debounce so queries dont trigger immediately
	const debouncedEmitChanges = _.debounce(emitChanges, 300);

	// Add a new filter group
	function addFilterGroup() {
		if (orderedFilterableColumns.length === 0) {
			return;
		}

		const firstCol = orderedFilterableColumns[0];
		const allowedOps = getAllowedOperators(
			firstCol.column,
			firstCol.paginationInfo
		);
		const defaultOp =
			firstCol.fieldInfo.fieldType === 'string'
				? FilterOperator.ILIKE
				: allowedOps.length > 0
					? allowedOps[0]
					: FilterOperator.EQUALS;

		const newFilter = createNewFilter(firstCol.column, defaultOp);

		const newGroup = create(FilterGroupSchema, {
			operator: LogicalOperator.OR,
			filters: [newFilter]
		});

		trackedFilterGroups = [
			...trackedFilterGroups,
			{ id: crypto.randomUUID(), group: newGroup }
		];
		emitFilterGroupChanges();
	}

	// Remove a filter group
	function removeFilterGroup(id: string) {
		trackedFilterGroups = trackedFilterGroups.filter((tg) => tg.id !== id);
		emitFilterGroupChanges();
	}

	// Update a filter group's logical operator
	function updateFilterGroupOperator(id: string, operator: LogicalOperator) {
		trackedFilterGroups = trackedFilterGroups.map((tg) => {
			if (tg.id !== id) return tg;

			return {
				id: tg.id,
				group: create(FilterGroupSchema, {
					operator,
					filters: tg.group.filters
				})
			};
		});
		emitFilterGroupChanges();
	}

	// Add a filter to a filter group
	function addFilterToGroup(groupId: string) {
		const group = trackedFilterGroups.find((tg) => tg.id === groupId);
		if (!group || orderedFilterableColumns.length === 0) return;

		const firstCol = orderedFilterableColumns[0];
		const allowedOps = getAllowedOperators(
			firstCol.column,
			firstCol.paginationInfo
		);
		const defaultOp =
			firstCol.fieldInfo.fieldType === 'string'
				? FilterOperator.ILIKE
				: allowedOps.length > 0
					? allowedOps[0]
					: FilterOperator.EQUALS;

		const newFilter = createNewFilter(firstCol.column, defaultOp);

		trackedFilterGroups = trackedFilterGroups.map((tg) => {
			if (tg.id !== groupId) return tg;

			return {
				id: tg.id,
				group: create(FilterGroupSchema, {
					operator: tg.group.operator,
					filters: [...tg.group.filters, newFilter]
				})
			};
		});
		emitFilterGroupChanges();
	}

	// Remove a filter from a filter group
	function removeFilterFromGroup(groupId: string, filterIndex: number) {
		trackedFilterGroups = trackedFilterGroups.map((tg) => {
			if (tg.id !== groupId) return tg;

			return {
				id: tg.id,
				group: create(FilterGroupSchema, {
					operator: tg.group.operator,
					filters: tg.group.filters.filter((_, i) => i !== filterIndex)
				})
			};
		});
		emitFilterGroupChanges();
	}

	// Update a filter within a filter group
	function updateFilterInGroup(
		groupId: string,
		filterIndex: number,
		filter: Filter
	) {
		trackedFilterGroups = trackedFilterGroups.map((tg) => {
			if (tg.id !== groupId) return tg;

			const newFilters = [...tg.group.filters];
			newFilters[filterIndex] = create(FilterSchema, {
				...filter,
				values: filterValuesForOperator(filter.operator, filter.values)
			});

			return {
				id: tg.id,
				group: create(FilterGroupSchema, {
					operator: tg.group.operator,
					filters: newFilters
				})
			};
		});
		emitFilterGroupChanges();
	}

	// Add a new filter
	function addFilter() {
		if (orderedFilterableColumns.length === 0) return;

		const firstCol = orderedFilterableColumns[0];
		const allowedOps = getAllowedOperators(
			firstCol.column,
			firstCol.paginationInfo
		);
		const defaultOp =
			firstCol.fieldInfo.fieldType === 'string'
				? FilterOperator.ILIKE
				: allowedOps.length > 0
					? allowedOps[0]
					: FilterOperator.EQUALS;

		const newFilter = createNewFilter(firstCol.column, defaultOp);
		trackedFilters = [
			...trackedFilters,
			{ id: crypto.randomUUID(), filter: newFilter }
		];
		emitChanges();
	}

	// Remove a filter
	function removeFilter(id: string) {
		trackedFilters = trackedFilters.filter((tf) => tf.id !== id);
		emitChanges();
	}

	// Update a filter's column
	function updateFilterColumn(id: string, columnName: string) {
		const colInfo = orderedFilterableColumns.find(
			(c) => c.column === columnName
		);
		if (!colInfo) return;

		trackedFilters = trackedFilters.map((tf) => {
			if (tf.id !== id) return tf;

			const allowedOps = getAllowedOperators(
				columnName,
				colInfo.paginationInfo
			);
			const currentOpValid = allowedOps.includes(tf.filter.operator);
			const newOperator = currentOpValid ? tf.filter.operator : allowedOps[0];

			return {
				id: tf.id,
				filter: createNewFilter(columnName, newOperator)
			};
		});
		emitChanges();
	}

	// Update a filter's operator
	function updateFilterOperator(id: string, operator: FilterOperator) {
		trackedFilters = trackedFilters.map((tf) => {
			if (tf.id !== id) return tf;

			const values = filterValuesForOperator(operator, tf.filter.values);

			return {
				id: tf.id,
				filter: create(FilterSchema, {
					column: tf.filter.column,
					operator,
					values
				})
			};
		});
		emitChanges();
	}

	// Set a filter value at index
	function setFilterValue(
		id: string,
		index: number,
		value: FilterValue | undefined,
		debounce = true
	) {
		trackedFilters = trackedFilters.map((tf) => {
			if (tf.id !== id) return tf;

			const newValues = [...tf.filter.values];

			if (value === undefined) {
				// Remove value at index
				newValues.splice(index, 1);
			} else {
				// Extend array if needed
				while (newValues.length <= index) {
					newValues.push(create(FilterValueSchema, {}));
				}
				newValues[index] = value;
			}

			return {
				id: tf.id,
				filter: create(FilterSchema, {
					column: tf.filter.column,
					operator: tf.filter.operator,
					values: newValues
				})
			};
		});

		if (debounce) {
			debouncedEmitChanges();
		} else {
			emitChanges();
		}
	}

	// Add value slot for multi-value filter
	function addValueSlot(id: string) {
		trackedFilters = trackedFilters.map((tf) => {
			if (tf.id !== id) return tf;
			return {
				id: tf.id,
				filter: create(FilterSchema, {
					column: tf.filter.column,
					operator: tf.filter.operator,
					values: [...tf.filter.values, create(FilterValueSchema, {})]
				})
			};
		});
	}

	// Remove a value from multi-value filter
	function removeFilterValue(id: string, index: number) {
		trackedFilters = trackedFilters.map((tf) => {
			if (tf.id !== id) return tf;
			return {
				id: tf.id,
				filter: create(FilterSchema, {
					column: tf.filter.column,
					operator: tf.filter.operator,
					values: tf.filter.values.filter((_, i) => i !== index)
				})
			};
		});
		emitChanges();
	}

	// Check if operator is JSON operator
	function isJsonOperator(operator: FilterOperator): boolean {
		return jsonOperators.has(operator);
	}

	// Get placeholder text
	function getPlaceholder(
		operator: FilterOperator,
		fieldType: DerivedFieldType
	): string {
		if (operator === FilterOperator.JSON_CONTAINS) return '{"key": "value"}';
		if (operator === FilterOperator.JSON_EXISTS) return 'key_name';
		if (operator === FilterOperator.JSON_PATH) return '$.store.book[*].author';
		if (
			operator === FilterOperator.JSON_ANY_EXISTS ||
			operator === FilterOperator.JSON_ALL_EXISTS
		)
			return 'key1, key2, ...';
		if (operator === FilterOperator.ILIKE) return 'Search...';
		if (fieldType === 'duration') return '1h30m';
		return 'Enter value...';
	}

	// Date conversion helpers
	function dateToCalendarDate(date: Date): DateValue {
		return new CalendarDate(
			date.getFullYear(),
			date.getMonth() + 1,
			date.getDate()
		);
	}

	function calendarDateToDate(calDate: DateValue): Date {
		return calDate.toDate(getLocalTimeZone());
	}

	// Value extraction helpers
	function getStringValue(fv: FilterValue | undefined): string {
		return fv?.stringValue ?? '';
	}

	function getIntValue(fv: FilterValue | undefined): string {
		if (fv?.intValue === undefined) return '';
		return String(fv.intValue);
	}

	function getDoubleValue(fv: FilterValue | undefined): string {
		if (fv?.doubleValue === undefined) return '';
		return String(fv.doubleValue);
	}

	function getTimestampValue(fv: FilterValue | undefined): Date | null {
		if (!fv?.timestampValue) return null;
		return new Date(Number(fv.timestampValue.seconds) * 1000);
	}

	// Value creation helpers
	function createStringValue(value: string): FilterValue {
		return create(FilterValueSchema, { stringValue: value });
	}

	function createIntValue(value: string): FilterValue {
		const parsed = BigInt(value);
		return create(FilterValueSchema, { intValue: parsed });
	}

	function createDoubleValue(value: string): FilterValue {
		const parsed = parseFloat(value);
		return create(FilterValueSchema, { doubleValue: parsed });
	}

	function createBoolValue(value: boolean): FilterValue {
		return create(FilterValueSchema, { stringValue: value ? 'true' : 'false' });
	}

	function createTimestampValue(date: Date): FilterValue {
		return create(FilterValueSchema, {
			timestampValue: timestampFromDate(date)
		});
	}

	// Render enum options for Combobox - NOTE: same pattern as FormField
	function renderEnumOptions(enumOptions: Record<string, string> | undefined) {
		if (!enumOptions) return [];
		return Object.entries(enumOptions)
			.filter(
				([k]) => !k.toLowerCase().includes('unspecified') && isNaN(Number(k))
			)
			.map(([label, value]) => ({
				label,
				value
			}));
	}

	// Boolean options - 3 states: unset, true, false
	const boolOptions = [
		{ label: 'True', value: 'true' },
		{ label: 'False', value: 'false' }
	];

	function getBoolDisplayValue(
		fv: FilterValue | undefined
	): string | undefined {
		if (!fv || !fv.stringValue) return undefined;
		return fv.stringValue;
	}

	// Get current enum value for display
	function getEnumDisplayValue(
		fv: FilterValue | undefined,
		fieldInfo: FieldInfo
	): string | undefined {
		if (!fv) return undefined;
		// Enum values can be sent as int or string
		if (fv.intValue !== undefined && fieldInfo.enumDescriptor) {
			const enumVal = fieldInfo.enumDescriptor.values.find(
				(v) => v.number === Number(fv.intValue)
			);
			return enumVal?.name;
		}
		if (fv.stringValue) {
			return fv.stringValue;
		}
		return undefined;
	}
</script>

<div class="flex flex-col gap-2">
	<!-- Add filter button area -->
	{#if addButtonArea}
		{@render addButtonArea(
			addFilter,
			addFilterGroup,
			orderedFilterableColumns.length > 0
		)}
	{:else if orderedFilterableColumns.length > 0}
		<div class="flex gap-2">
			<Button variant="outline" size="sm" class="w-fit" onclick={addFilter}>
				<ListFilter class="mr-2 h-4 w-4" />
				Add Filter
			</Button>
			<Button
				variant="outline"
				size="sm"
				class="w-fit"
				onclick={addFilterGroup}
			>
				<ListFilter class="mr-2 h-4 w-4" />
				Add Filter Group
			</Button>
		</div>
	{/if}

	{#if trackedFilters.length > 0}
		<div class="flex flex-col gap-2">
			{#each trackedFilters as tracked (tracked.id)}
				{@const colInfo = orderedFilterableColumns.find(
					(c) => c.column === tracked.filter.column
				)}
				{@const fieldInfo =
					colInfo?.fieldInfo ?? getFieldInfo(tracked.filter.column)}
				{@const allowedOps = colInfo
					? getAllowedOperators(colInfo.column, colInfo.paginationInfo)
					: []}
				{@const needsValue = !noValueOperators.has(tracked.filter.operator)}
				{@const needsTwoValues = twoValueOperators.has(tracked.filter.operator)}
				{@const allowsMultiValue = multiValueOperators.has(
					tracked.filter.operator
				)}
				{@const isJson = isJsonOperator(tracked.filter.operator)}
				{@const useJSONBuilder =
					fieldInfo.isRepeated &&
					colInfo?.columnConfig?.fieldDescriptor?.fieldKind === 'list' &&
					colInfo?.columnConfig?.fieldDescriptor?.listKind === 'message'}

				<div
					class="flex flex-wrap items-center gap-2 rounded-md border bg-muted/30 p-2"
				>
					<!-- Column selector -->
					<Select.Root
						type="single"
						value={tracked.filter.column}
						onValueChange={(v) => v && updateFilterColumn(tracked.id, v)}
					>
						<Select.Trigger class="h-8 w-40">
							<span class="truncate"
								>{colInfo?.label || tracked.filter.column}</span
							>
						</Select.Trigger>
						<Select.Content>
							{#each orderedFilterableColumns as col, i (i)}
								<Select.Item value={col.column} label={col.label}>
									{col.label}
								</Select.Item>
							{/each}
						</Select.Content>
					</Select.Root>

					<!-- Operator selector -->
					{#if !useJSONBuilder}
						<Select.Root
							type="single"
							value={String(tracked.filter.operator)}
							onValueChange={(v) =>
								v &&
								updateFilterOperator(tracked.id, Number(v) as FilterOperator)}
						>
							<Select.Trigger class="h-8 w-44">
								<span class="truncate"
									>{operatorLabels[tracked.filter.operator]}</span
								>
							</Select.Trigger>
							<Select.Content>
								{#each allowedOps as op (op)}
									<Select.Item value={String(op)} label={operatorLabels[op]}>
										{operatorLabels[op]}
									</Select.Item>
								{/each}
							</Select.Content>
						</Select.Root>
					{/if}

					<!-- JSON Filter Builder -->
					{#if useJSONBuilder && colInfo?.columnConfig?.fieldDescriptor}
						<JSONFilterBuilder
							fieldDescriptor={colInfo.columnConfig.fieldDescriptor}
							onQueryChange={(jsonPath) => {
								// Auto-set operator to JSON_PATH
								if (tracked.filter.operator !== FilterOperator.JSON_PATH) {
									updateFilterOperator(tracked.id, FilterOperator.JSON_PATH);
								}
								// Set json path
								setFilterValue(
									tracked.id,
									0,
									jsonPath
										? create(FilterValueSchema, { stringValue: jsonPath })
										: undefined
								);
							}}
						/>
					{:else if needsValue}
						{@const valueCount = needsTwoValues
							? Math.max(tracked.filter.values.length, 2)
							: Math.max(tracked.filter.values.length, 1)}
						<div class="flex flex-wrap items-center gap-2">
							{#each Array(valueCount) as _i, valueIndex (valueIndex)}
								{@const filterValue = tracked.filter.values[valueIndex]}
								{#if needsTwoValues && valueIndex === 1}
									<span class="text-sm text-muted-foreground">and</span>
								{/if}

								<div class="flex items-center gap-1">
									<!-- Enum field -->
									{#if fieldInfo.fieldType === 'enum' && fieldInfo.enumOptions && !isJson}
										{@const enumDisplayValue = getEnumDisplayValue(
											filterValue,
											fieldInfo
										)}
										{@const enumLabel = enumDisplayValue
											? Object.entries(fieldInfo.enumOptions).find(
													([_, v]) => v === enumDisplayValue
												)?.[0]
											: undefined}
										<div class="w-40">
											<Combobox
												options={renderEnumOptions(fieldInfo.enumOptions)}
												value={enumDisplayValue}
												onSelectItem={(value: string) => {
													// Look up enum number from descriptor - enums are integers over the wire
													const enumVal = fieldInfo.enumDescriptor?.values.find(
														(v) => v.name === value
													);
													if (enumVal) {
														setFilterValue(
															tracked.id,
															valueIndex,
															create(FilterValueSchema, {
																intValue: BigInt(enumVal.number)
															})
														);
													}
												}}
												onDeselectItem={() => {
													setFilterValue(tracked.id, valueIndex, undefined);
												}}
												selectHelpText="Select..."
												searchHelpText="Search..."
											>
												{#snippet triggerBtn()}
													<div
														class="flex h-9 w-full items-center justify-between gap-2 rounded-md border border-input bg-transparent px-3 text-sm shadow-xs dark:bg-input/30 dark:hover:bg-input/50"
														title={enumLabel || ''}
													>
														<span
															class={cn(
																!enumLabel
																	? 'text-muted-foreground'
																	: 'text-foreground',
																'min-w-0 truncate'
															)}
														>
															{enumLabel || 'Select...'}
														</span>
														<ChevronDownIcon
															class="size-4 shrink-0 opacity-50"
														/>
													</div>
												{/snippet}
											</Combobox>
										</div>
										<!-- Bool field - 3 state select (unset, true, false) -->
									{:else if fieldInfo.fieldType === 'bool' && !isJson}
										{@const boolDisplayValue = getBoolDisplayValue(filterValue)}
										<div class="w-28">
											<Combobox
												options={boolOptions}
												value={boolDisplayValue}
												onSelectItem={(value: string) => {
													setFilterValue(
														tracked.id,
														valueIndex,
														createBoolValue(value === 'true')
													);
												}}
												onDeselectItem={() => {
													setFilterValue(tracked.id, valueIndex, undefined);
												}}
												selectHelpText="Select..."
											>
												{#snippet triggerBtn()}
													<div
														class="flex h-9 w-full items-center justify-between gap-2 rounded-md border border-input bg-transparent px-3 text-sm shadow-xs dark:bg-input/30 dark:hover:bg-input/50"
													>
														<span
															class={cn(
																!boolDisplayValue
																	? 'text-muted-foreground'
																	: 'text-foreground',
																'min-w-0 truncate capitalize'
															)}
														>
															{boolDisplayValue || 'Select...'}
														</span>
														<ChevronDownIcon
															class="size-4 shrink-0 opacity-50"
														/>
													</div>
												{/snippet}
											</Combobox>
										</div>
										<!-- JSON or string field -->
									{:else if isJson || fieldInfo.fieldType === 'string'}
										<Input
											type="text"
											class="w-40 bg-transparent"
											value={getStringValue(filterValue)}
											oninput={(e) => {
												const val = e.currentTarget.value;
												setFilterValue(
													tracked.id,
													valueIndex,
													_.isEmpty(val) ? undefined : createStringValue(val)
												);
											}}
											placeholder={getPlaceholder(
												tracked.filter.operator,
												fieldInfo.fieldType
											)}
										/>
										<!-- Int field -->
									{:else if fieldInfo.fieldType === 'int'}
										<Input
											type="number"
											class="w-38 bg-transparent [&::-webkit-inner-spin-button]:ml-2 [&::-webkit-outer-spin-button]:ml-2"
											value={getIntValue(filterValue)}
											oninput={(e) => {
												const val = e.currentTarget.value;
												setFilterValue(
													tracked.id,
													valueIndex,
													_.isEmpty(val) ? undefined : createIntValue(val)
												);
											}}
											placeholder="Enter number..."
										/>
										<!-- Double field -->
									{:else if fieldInfo.fieldType === 'double'}
										<Input
											type="number"
											step="any"
											class="[&::-webkit-inner-spin-button]:ml-2[&::-webkit-outer-spin-button]:ml-2 w-38 bg-transparent"
											value={getDoubleValue(filterValue)}
											oninput={(e) => {
												const val = e.currentTarget.value;
												setFilterValue(
													tracked.id,
													valueIndex,
													_.isEmpty(val) ? undefined : createDoubleValue(val)
												);
											}}
											placeholder="Enter number..."
										/>
										<!-- Timestamp field -->
									{:else if fieldInfo.fieldType === 'timestamp'}
										{@const dateValue = getTimestampValue(filterValue)}
										<Popover.Root>
											<Popover.Trigger>
												{#snippet child({ props })}
													<Button
														variant="outline"
														class={cn(
															'h-9 w-48 justify-start text-left font-normal',
															!dateValue && 'text-muted-foreground'
														)}
														{...props}
													>
														<CalendarIcon class="mr-2 h-4 w-4" />
														{dateValue ? df.format(dateValue) : 'Pick a date'}
													</Button>
												{/snippet}
											</Popover.Trigger>
											<Popover.Content class="w-auto p-0" align="start">
												<Calendar.Calendar
													type="single"
													value={dateValue
														? dateToCalendarDate(dateValue)
														: undefined}
													onValueChange={(v: DateValue | undefined) => {
														if (v) {
															setFilterValue(
																tracked.id,
																valueIndex,
																createTimestampValue(calendarDateToDate(v))
															);
														}
													}}
												/>
											</Popover.Content>
										</Popover.Root>
										<!-- Duration field -->
									{:else if fieldInfo.fieldType === 'duration'}
										<Input
											type="text"
											class="w-32 bg-transparent"
											value={getStringValue(filterValue)}
											oninput={(e) => {
												const val = e.currentTarget.value;
												setFilterValue(
													tracked.id,
													valueIndex,
													_.isEmpty(val) ? undefined : createStringValue(val)
												);
											}}
											placeholder="1h30m"
										/>
										<!-- Fallback - text -->
									{:else}
										<Input
											type="text"
											class="w-40 bg-transparent"
											value={getStringValue(filterValue)}
											oninput={(e) => {
												const val = e.currentTarget.value;
												setFilterValue(
													tracked.id,
													valueIndex,
													_.isEmpty(val) ? undefined : createStringValue(val)
												);
											}}
											placeholder="Enter value..."
										/>
									{/if}

									<!-- Remove multi-value filters -->
									{#if allowsMultiValue && tracked.filter.values.length > 1}
										<Button
											variant="ghost"
											size="icon"
											class="h-6 w-6"
											onclick={() => removeFilterValue(tracked.id, valueIndex)}
										>
											<XIcon class="h-3 w-3" />
										</Button>
									{/if}
								</div>
							{/each}

							<!-- Add multi-value filters -->
							{#if allowsMultiValue}
								<Button
									variant="ghost"
									size="sm"
									class="h-7 px-2"
									onclick={() => addValueSlot(tracked.id)}
								>
									<PlusIcon class="mr-1 h-3 w-3" />
									Add
								</Button>
							{/if}
						</div>
					{/if}

					<!-- Remove filter button -->
					<Button
						variant="ghost"
						size="icon"
						class="ml-auto h-7 w-7"
						onclick={() => removeFilter(tracked.id)}
					>
						<XIcon class="h-4 w-4" />
					</Button>
				</div>
			{/each}
		</div>
	{/if}

	{#if trackedFilterGroups.length > 0}
		<div class="flex flex-col gap-2">
			{#each trackedFilterGroups as trackedGroup (trackedGroup.id)}
				<div class="rounded-md border bg-muted/30 p-2">
					<!-- Filter group header -->
					<div class="mb-2 flex items-center gap-2">
						<span class="text-sm font-medium">Filter Group</span>
						<Select.Root
							type="single"
							value={String(trackedGroup.group.operator)}
							onValueChange={(v) =>
								v &&
								updateFilterGroupOperator(
									trackedGroup.id,
									Number(v) as LogicalOperator
								)}
						>
							<Select.Trigger class="h-7 w-20">
								<span class="text-sm">
									{logicalOperatorLabels[trackedGroup.group.operator]}
								</span>
							</Select.Trigger>
							<Select.Content>
								<Select.Item value={String(LogicalOperator.AND)} label="AND">
									AND
								</Select.Item>
								<Select.Item value={String(LogicalOperator.OR)} label="OR">
									OR
								</Select.Item>
							</Select.Content>
						</Select.Root>
						<Button
							variant="ghost"
							size="icon"
							class="ml-auto h-6 w-6"
							onclick={() => removeFilterGroup(trackedGroup.id)}
						>
							<XIcon class="h-3 w-3" />
						</Button>
					</div>

					<!-- Filters within the group -->
					<div class="flex flex-col gap-2">
						{#each trackedGroup.group.filters as filter, filterIndex (filterIndex)}
							{@const colInfo = orderedFilterableColumns.find(
								(c) => c.column === filter.column
							)}
							{@const fieldInfo =
								colInfo?.fieldInfo ?? getFieldInfo(filter.column)}
							{@const allowedOps = colInfo
								? getAllowedOperators(colInfo.column, colInfo.paginationInfo)
								: []}
							{@const needsValue = !noValueOperators.has(filter.operator)}
							{@const needsTwoValues = twoValueOperators.has(filter.operator)}
							{@const isJson = isJsonOperator(filter.operator)}
							{@const useJSONBuilder =
								fieldInfo.isRepeated &&
								colInfo?.columnConfig?.fieldDescriptor?.fieldKind === 'list' &&
								colInfo?.columnConfig?.fieldDescriptor?.listKind === 'message'}

							<div
								class="flex flex-wrap items-center gap-2 rounded border bg-background/50 p-2"
							>
								<!-- Column selector -->
								<Select.Root
									type="single"
									value={filter.column}
									onValueChange={(v) =>
										v &&
										updateFilterInGroup(
											trackedGroup.id,
											filterIndex,
											create(FilterSchema, {
												column: v,
												operator: filter.operator,
												values: filter.values
											})
										)}
								>
									<Select.Trigger class="h-8 w-40">
										<span class="truncate"
											>{colInfo?.label || filter.column}</span
										>
									</Select.Trigger>
									<Select.Content>
										{#each orderedFilterableColumns as col, i (i)}
											<Select.Item value={col.column} label={col.label}>
												{col.label}
											</Select.Item>
										{/each}
									</Select.Content>
								</Select.Root>

								<!-- Operator selector -->
								{#if !useJSONBuilder}
									<Select.Root
										type="single"
										value={String(filter.operator)}
										onValueChange={(v) =>
											v &&
											updateFilterInGroup(
												trackedGroup.id,
												filterIndex,
												create(FilterSchema, {
													column: filter.column,
													operator: Number(v) as FilterOperator,
													values: filter.values
												})
											)}
									>
										<Select.Trigger class="h-8 w-44">
											<span class="truncate"
												>{operatorLabels[filter.operator]}</span
											>
										</Select.Trigger>
										<Select.Content>
											{#each allowedOps as op (op)}
												<Select.Item
													value={String(op)}
													label={operatorLabels[op]}
												>
													{operatorLabels[op]}
												</Select.Item>
											{/each}
										</Select.Content>
									</Select.Root>
								{/if}

								<!-- Value inputs (simplified for filter groups) -->
								{#if needsValue && !useJSONBuilder}
									{@const valueCount = needsTwoValues
										? Math.max(filter.values.length, 2)
										: Math.max(filter.values.length, 1)}
									<div class="flex flex-wrap items-center gap-2">
										{#each Array(valueCount) as _i, valueIndex (valueIndex)}
											{@const filterValue = filter.values[valueIndex]}
											{#if needsTwoValues && valueIndex === 1}
												<span class="text-sm text-muted-foreground">and</span>
											{/if}

											{#if fieldInfo.fieldType === 'string' || isJson}
												<Input
													type="text"
													class="w-40 bg-transparent"
													value={getStringValue(filterValue)}
													oninput={(e) => {
														const val = e.currentTarget.value;
														const newValues = [...filter.values];
														newValues[valueIndex] = _.isEmpty(val)
															? create(FilterValueSchema, {})
															: createStringValue(val);
														updateFilterInGroup(
															trackedGroup.id,
															filterIndex,
															create(FilterSchema, {
																column: filter.column,
																operator: filter.operator,
																values: newValues
															})
														);
													}}
													placeholder={getPlaceholder(
														filter.operator,
														fieldInfo.fieldType
													)}
												/>
											{:else if fieldInfo.fieldType === 'int'}
												<Input
													type="number"
													class="w-38 bg-transparent [&::-webkit-inner-spin-button]:ml-2 [&::-webkit-outer-spin-button]:ml-2"
													value={getIntValue(filterValue)}
													oninput={(e) => {
														const val = e.currentTarget.value;
														const newValues = [...filter.values];
														newValues[valueIndex] = _.isEmpty(val)
															? create(FilterValueSchema, {})
															: createIntValue(val);
														updateFilterInGroup(
															trackedGroup.id,
															filterIndex,
															create(FilterSchema, {
																column: filter.column,
																operator: filter.operator,
																values: newValues
															})
														);
													}}
													placeholder="Enter number..."
												/>
											{:else}
												<Input
													type="text"
													class="w-40 bg-transparent"
													value={getStringValue(filterValue)}
													oninput={(e) => {
														const val = e.currentTarget.value;
														const newValues = [...filter.values];
														newValues[valueIndex] = _.isEmpty(val)
															? create(FilterValueSchema, {})
															: createStringValue(val);
														updateFilterInGroup(
															trackedGroup.id,
															filterIndex,
															create(FilterSchema, {
																column: filter.column,
																operator: filter.operator,
																values: newValues
															})
														);
													}}
													placeholder="Enter value..."
												/>
											{/if}
										{/each}
									</div>
								{/if}

								<!-- Remove filter from group button -->
								<Button
									variant="ghost"
									size="icon"
									class="ml-auto h-6 w-6"
									onclick={() =>
										removeFilterFromGroup(trackedGroup.id, filterIndex)}
								>
									<XIcon class="h-3 w-3" />
								</Button>
							</div>
						{/each}

						<!-- Add filter to group button -->
						<Button
							variant="ghost"
							size="sm"
							class="w-fit"
							onclick={() => addFilterToGroup(trackedGroup.id)}
						>
							<PlusIcon class="mr-1 h-3 w-3" />
							Add Filter
						</Button>
					</div>
				</div>
			{/each}
		</div>
	{/if}
</div>
