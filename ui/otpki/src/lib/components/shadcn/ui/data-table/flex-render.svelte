<script
	lang="ts"
	generics="TData extends RowData, TValue extends CellData, TContext extends HeaderContext<DataTableFeatures, TData, TValue> | CellContext<DataTableFeatures, TData, TValue>"
>
	import type { CellContext, CellData, ColumnDefTemplate, HeaderContext, RowData } from "@tanstack/table-core";
	import type { DataTableFeatures } from "./data-table.svelte.js";
	import { RenderComponentConfig, RenderSnippetConfig } from "./render-helpers.js";
	type Props = {
		/** The cell or header field of the current cell's column definition. */
		content?: TContext extends HeaderContext<DataTableFeatures, TData, TValue>
			? ColumnDefTemplate<HeaderContext<DataTableFeatures, TData, TValue>>
			: TContext extends CellContext<DataTableFeatures, TData, TValue>
				? ColumnDefTemplate<CellContext<DataTableFeatures, TData, TValue>>
				: never;
		/** The result of the `getContext()` function of the header or cell */
		context: TContext;
	};

	let { content, context }: Props = $props();
</script>

{#if typeof content === "string"}
	{content}
{:else if content instanceof Function}
	<!-- It's unlikely that a CellContext will be passed to a Header -->
	<!-- eslint-disable-next-line @typescript-eslint/no-explicit-any -->
	{@const result = content(context as any)}
	{#if result instanceof RenderComponentConfig}
		{@const { component: Component, props } = result}
		<Component {...props} />
	{:else if result instanceof RenderSnippetConfig}
		{@const { snippet, params } = result}
		{@render snippet(params)}
	{:else}
		{result}
	{/if}
{/if}
