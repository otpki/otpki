import {
	columnFilteringFeature,
	columnVisibilityFeature,
	constructTable,
	rowPaginationFeature,
	rowSelectionFeature,
	rowSortingFeature,
	tableFeatures,
	type RowData,
	type TableOptions,
} from "@tanstack/table-core";
import { storeReactivityBindings } from "@tanstack/table-core/store-reactivity-bindings";

export const dataTableFeatures = tableFeatures({
	coreReactivityFeature: storeReactivityBindings(),
	columnFilteringFeature,
	columnVisibilityFeature,
	rowPaginationFeature,
	rowSelectionFeature,
	rowSortingFeature,
});

export type DataTableFeatures = typeof dataTableFeatures;
type DataTableOptions<TData extends RowData> = Omit<
	TableOptions<DataTableFeatures, TData>,
	"features"
>;

/** Creates a reactive TanStack Table v9 instance for the data-table components. */
export function createDataTable<TData extends RowData>(
	options: DataTableOptions<TData>
) {
	const mergeOptions = (
		defaults: TableOptions<DataTableFeatures, TData>,
		updates: Partial<TableOptions<DataTableFeatures, TData>>
	) => ({ ...defaults, ...updates });

	const table = constructTable<DataTableFeatures, TData>(
		{
			...options,
			features: dataTableFeatures,
			mergeOptions,
		}
	);

	$effect.pre(() => {
		const nextOptions = {
			...options,
			features: dataTableFeatures,
			mergeOptions,
		};
		table.setOptions((previous) => ({
			...previous,
			...nextOptions,
				features: dataTableFeatures,
				mergeOptions,
		}));
	});

	return table;
}
