import { fromJson, toJson } from '@bufbuild/protobuf';
import type { ColumnVisibilityState } from '@tanstack/table-core';
import _ from 'lodash';

import {
	type Filter,
	type FilterGroup,
	type FilterJson,
	FilterOperator,
	FilterSchema,
	type LogicalOperator
} from '#proto/otpki/pgprotopaginate/v1/query_pb';

// JSON representation of FilterGroup for localStorage serialization
type FilterGroupJson = {
	operator: LogicalOperator;
	filters: FilterJson[];
};

export interface TableState {
	filters: Filter[];
	filterGroups: FilterGroup[];
	columnVisibility: ColumnVisibilityState;
	pageSize: number;
	currentPage: number;
}

function load(tableId: string): TableState | null {
	if (_.isUndefined(window)) return null;
	try {
		const stored = localStorage.getItem(`table-state-${tableId}`);
		if (!stored) return null;
		const parsed = JSON.parse(stored);
		const filters = parsed.filters.map((f: FilterJson) => {
			const filter = fromJson(FilterSchema, f);
			// Strip percent signs from LIKE/ILIKE values when loading from cache
			if (
				filter.operator === FilterOperator.LIKE ||
				filter.operator === FilterOperator.ILIKE
			) {
				return {
					...filter,
					values: filter.values.map((fv) => {
						if (fv.stringValue) {
							return {
								...fv,
								stringValue: fv.stringValue.replace(/^%+|%+$/g, '')
							};
						}
						return fv;
					})
				};
			}
			return filter;
		});
		const filterGroups = (parsed.filterGroups || []).map(
			(fg: FilterGroupJson) => {
				// FilterGroup doesn't have a schema in the protobuf package,
				// so we reconstruct it from the JSON
				return {
					operator: fg.operator,
					filters: fg.filters.map((f: FilterJson) => fromJson(FilterSchema, f))
				};
			}
		);
		return {
			filters,
			filterGroups,
			columnVisibility: parsed.columnVisibility,
			pageSize: parsed.pageSize,
			currentPage: Math.max(0, Math.floor(parsed.currentPage)) || 0
		};
	} catch {
		return null;
	}
}

function save(tableId: string, state: TableState): void {
	if (_.isUndefined(window)) return;
	try {
		localStorage.setItem(
			`table-state-${tableId}`,
			JSON.stringify({
				filters: state.filters.map((f) => toJson(FilterSchema, f)),
				filterGroups: state.filterGroups.map((fg) => ({
					operator: fg.operator,
					filters: fg.filters.map((f) => toJson(FilterSchema, f))
				})),
				columnVisibility: state.columnVisibility,
				pageSize: state.pageSize,
				currentPage: state.currentPage
			})
		);
	} catch {
		/* move on */
	}
}

export class TableStateManager {
	private tableId: string;
	private _filters = $state<Filter[]>([]);
	private _filterGroups = $state<FilterGroup[]>([]);
	private _columnVisibility = $state<ColumnVisibilityState>({});
	private _pageSize = $state<number>(10);
	private _currentPage = $state<number>(0);

	constructor(tableId: string, defaults?: Partial<TableState>) {
		this.tableId = tableId;
		const stored = load(tableId);
		if (stored) {
			this._filters = stored.filters;
			this._filterGroups = stored.filterGroups;
			this._columnVisibility = stored.columnVisibility;
			this._pageSize = stored.pageSize;
			this._currentPage = stored.currentPage;
		} else if (defaults) {
			this._filters = defaults.filters ?? [];
			this._filterGroups = defaults.filterGroups ?? [];
			this._columnVisibility = defaults.columnVisibility ?? {};
			this._pageSize = defaults.pageSize ?? 10;
			this._currentPage = defaults.currentPage ?? 0;
		}
	}

	get filters() {
		return this._filters;
	}
	get filterGroups() {
		return this._filterGroups;
	}
	get columnVisibility() {
		return this._columnVisibility;
	}
	get pageSize() {
		return this._pageSize;
	}
	get currentPage() {
		return this._currentPage;
	}

	setFilters(filters: Filter[]) {
		this._filters = filters;
		this._currentPage = 0;
		this.persist();
	}

	setFilterGroups(filterGroups: FilterGroup[]) {
		this._filterGroups = filterGroups;
		this._currentPage = 0;
		this.persist();
	}

	setColumnVisibility(visibility: ColumnVisibilityState) {
		this._columnVisibility = visibility;
		this.persist();
	}

	setPageSize(size: number) {
		this._pageSize = size;
		this._currentPage = 0;
		this.persist();
	}

	setCurrentPage(page: number) {
		this._currentPage = Math.max(0, page);
		this.persist();
	}

	validateCurrentPage(totalCount: number): boolean {
		const maxPage =
			totalCount === 0 ? 0 : Math.ceil(totalCount / this._pageSize) - 1;
		const clamped = Math.min(
			Math.max(0, this._currentPage),
			Math.max(0, maxPage)
		);
		if (clamped !== this._currentPage) {
			this._currentPage = clamped;
			this.persist();
			return true;
		}
		return false;
	}

	private persist() {
		save(this.tableId, {
			filters: this._filters,
			filterGroups: this._filterGroups,
			columnVisibility: this._columnVisibility,
			pageSize: this._pageSize,
			currentPage: this._currentPage
		});
	}
}

export function createTableStateManager(
	tableId: string,
	defaults?: Partial<TableState>
) {
	return new TableStateManager(tableId, defaults);
}
