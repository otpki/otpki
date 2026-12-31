import type {
	DescField,
	DescMessage,
	DescMethodUnary
} from '@bufbuild/protobuf';
import type { Component } from 'svelte';

import type {
	Filter,
	FilterGroup
} from '#proto/otpki/pgprotopaginate/v1/query_pb';

export type CellRenderer = (
	value: unknown,
	row: unknown
) =>
	| string
	| {
			component: Component;
			props: Record<string, unknown>;
	  };
export type ColumnConfig<TData = unknown, TValue = unknown> = {
	key: string;
	header: string;
	subHeader?: string; // Muted flavor text for compound col header
	accessorKey?: string;
	accessorFn?: (row: TData) => TValue;
	cell?: CellRenderer;
	align?: 'left' | 'center' | 'right';
	enableSorting?: boolean;
	startHidden?: boolean;
	sortKey?: string; // Column name for sorting w/ PaginationRequest.sort
	position?: number; // Optional position for column ordering
	fieldDescriptor?: DescField; // Pb field for type info
	group?: string; // Header group label, members merge under it
};

export type RowStyle = 'success' | 'info' | 'warning' | 'danger' | 'neutral';
export interface RowDecoration {
	style?: RowStyle; // same as toasts (success = green, err = red, ...)
	intensity?: number; // makes more or less prominent
	accent?: boolean; // the little left edge decoration
	dim?: boolean; // dim the row
	pulse?: boolean; // animate the row, pulses for really bad stuff
	title?: string; // hover the row to get a description of an err or warning, etc.
	class?: string; // byo-row-styling
}

export type RowDecorationResult =
	RowDecoration | RowStyle | null | undefined | false;

export type RowDecorator<TData = unknown> = (
	// falsy means no decoration
	row: TData
) => RowDecorationResult;

export interface ForeignKeyMapping {
	path: string; // The path of the table ref by the fk, ie '/profiles'
	field?: string; // Deprecated: use searchField
	searchField?: string; // Field to filter by when navigating/searching
	displayField?: string; // Field to display in the cell
	method?: DescMethodUnary; // List method used to batch-fetch display values
	requestSchema?: DescMessage; // List request schema for the method
	displayValues?: Record<string, string>; // Resolved display values keyed by search value
	getDisplayValue?: (item: Record<string, unknown>) => string;
}

export interface CompoundCellConfig {
	nameKey: string; // Readable column key
	fallbackNameKeys?: string[]; // Used in order when the primary name is empty
	idKey?: string; // Defaults to id (uuid probably)
	header?: string; // Defaults to the resolved label for nameKey
	position?: number; // Column ordering, defaults to first col
}

export const COMPOUND_ROW_KEY = '__compoundRow';
export interface QuerySelection {
	filters: Filter[];
	filterGroups: FilterGroup[];
	label: string;
	count: number;
}

export interface TableView {
	listItemSchema?: DescMessage;
	foreignKeys?: Record<string, ForeignKeyMapping>;
	filters: Filter[];
	filterGroups: FilterGroup[];
	selection?: QuerySelection;
	totalCount: number;
}

export interface ColumnOptions {
	exclude?: string[]; // Not in dropdown, not in table
	hide?: string[]; // In dropdown, not in table (initially)
	include?: string[]; // In dropdown, in table (initially)
	labelMap?: Record<string, string>; // Easy way to relabel headers as needed
	customRenderers?: Record<string, CellRenderer>;
	positions?: Record<string, number>; // Map of field names to their position
	groups?: Record<string, string[]>; // Group label to ordered member field names
	foreignKeys?: Record<string, ForeignKeyMapping>; // Map of field names to foreign key configs
	compoundKeys?: CompoundCellConfig; // Collapsed id + designated "label" col
}
