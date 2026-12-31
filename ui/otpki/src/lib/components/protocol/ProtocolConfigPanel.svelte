<script lang="ts">
	import { create, type DescMessage, ScalarType } from '@bufbuild/protobuf';
	import type { Component } from 'svelte';

	import { buttonVariants } from '#lib/components/shadcn/ui/button';
	import { createQueries, inFilter, paginationRequest } from '#lib/pki-query';
	import {
		type ColumnOptions,
		COMPOUND_ROW_KEY,
		type ForeignKeyMapping
	} from '#lib/types/components/table.svelte';
	import { items } from '#lib/types/navigation/navbar';
	import { toForeignKeyValues } from '#lib/utils/export-data';
	import { generateColumnsFromSchema } from '#lib/utils/protobuf-columns';
	import { cn } from '#lib/utils/shadcn';
	import { resolve } from '$app/paths';
	import type { Path } from '$app/types';

	import type { ProtocolEndpoint } from './endpoints';
	import ProtocolEndpoints from './ProtocolEndpoints.svelte';

	/**
	 * Detail panel content for a protocol configuration row. Reuses the list
	 * table's columnOptions so labels, enum badges, foreign-key names and custom
	 * renderers match the table; binary fields are never rendered.
	 */
	interface Props {
		/** Message schema of the config, e.g. CMPProtocolConfigSchema. */
		schema: DescMessage;
		/** The selected row data. */
		config: object;
		columnOptions?: ColumnOptions;
		/** When provided, renders the config's endpoints with its name as {alias}. */
		endpoints?: ProtocolEndpoint[];
		title?: string;
		class?: string;
	}

	type RenderedValue =
		| string
		| { component: Component; props: Record<string, unknown> }
		| { json: string };

	type Row =
		| {
				kind: 'foreignKey';
				key: string;
				label: string;
				mapping: ForeignKeyMapping;
				values: (string | number | bigint)[];
		  }
		| {
				kind: 'value';
				key: string;
				label: string;
				rendered: RenderedValue;
		  };

	let {
		schema,
		config,
		columnOptions = {},
		endpoints = [],
		title = 'Configuration',
		class: className
	}: Props = $props();

	const record = $derived(config as Record<string, unknown>);
	const alias = $derived(typeof record.name === 'string' ? record.name : '');

	function isBytesField(fieldDescriptor: Props['schema']['fields'][number]) {
		return (
			fieldDescriptor.fieldKind === 'scalar' &&
			fieldDescriptor.scalar === ScalarType.BYTES
		);
	}

	const jsonReplacer = (_key: string, value: unknown) =>
		typeof value === 'bigint' ? value.toString() : value;

	// Resolve foreign-key display names for the selected config, mirroring
	// QueryDataTable: batch-fetch each mapping's method with an IN filter over
	// the referenced ids, then map id -> display value.
	const foreignKeyLookups = $derived.by(() => {
		const foreignKeys = columnOptions.foreignKeys;
		if (!foreignKeys) return [];
		return Object.entries(foreignKeys)
			.map(([columnKey, mapping]) => {
				if (!mapping.method || !mapping.requestSchema) return null;
				const searchField = mapping.searchField || mapping.field || 'id';
				const values = [
					...new Set(toForeignKeyValues(record[columnKey], mapping).map(String))
				];
				if (values.length === 0) return null;
				return { columnKey, mapping, searchField, values };
			})
			.filter(
				(lookup): lookup is NonNullable<typeof lookup> => lookup !== null
			);
	});

	const foreignKeyQueries = createQueries(
		() =>
			foreignKeyLookups.map((lookup) => ({
				schema: lookup.mapping.method!,
				input: create(lookup.mapping.requestSchema!, {
					pagination: paginationRequest({
						pageSize: BigInt(lookup.values.length),
						filters: [inFilter(lookup.searchField, lookup.values)]
					})
				})
			})),
		{}
	);

	const foreignKeyDisplayValues = $derived.by(() => {
		const displayValues: Record<string, Record<string, string>> = {};
		for (const [index, lookup] of foreignKeyLookups.entries()) {
			const results =
				((foreignKeyQueries?.[index]?.data as { data?: unknown[] } | undefined)
					?.data as Record<string, unknown>[] | undefined) || [];
			const lookupValues: Record<string, string> = {};
			for (const item of results) {
				const key = item[lookup.searchField];
				if (key === null || key === undefined) continue;
				const value =
					lookup.mapping.getDisplayValue?.(item) ??
					item[lookup.mapping.displayField || lookup.searchField] ??
					key;
				lookupValues[String(key)] = String(value);
			}
			displayValues[lookup.columnKey] = lookupValues;
		}
		return displayValues;
	});

	function navIconFor(mapping: ForeignKeyMapping) {
		if (!mapping.path) return undefined;

		return items.find(
			(i) =>
				i.title !== 'Home' && i.url && mapping.path!.indexOf(i.url[0]) != -1
		)?.icon;
	}

	// mapping.path may be passed raw (/certificate-authorities) or already
	// resolved with the app base (/ui/certificate-authorities); normalize to a
	// base-relative path so resolve() produces the right href either way.
	function fkPath(
		mapping: ForeignKeyMapping,
		value: unknown
	): Path | undefined {
		if (!mapping.path) return undefined;

		const path =
			resolve('') && mapping.path.startsWith(resolve(`/`.slice(1)))
				? mapping.path.slice(resolve('').length)
				: mapping.path;
		const searchField = mapping.searchField || mapping.field || 'id';
		const separator = path.includes('?') ? '&' : '?';
		const params = `col=${encodeURIComponent(searchField)}&op=EQUALS&val=${encodeURIComponent(String(value))}`;
		return `${path}${separator}${params}` as Path;
	}

	const rows: Row[] = $derived.by(() => {
		return generateColumnsFromSchema(schema, columnOptions)
			.filter(
				(col) =>
					col.key !== COMPOUND_ROW_KEY &&
					!(col.fieldDescriptor && isBytesField(col.fieldDescriptor))
			)
			.map((col) => {
				const mapping = columnOptions.foreignKeys?.[col.key];
				if (mapping) {
					return {
						kind: 'foreignKey' as const,
						key: col.key,
						label: col.header,
						mapping,
						values: toForeignKeyValues(record[col.key], mapping)
					};
				}
				const raw = record[col.key];
				let rendered: RenderedValue = col.cell?.(raw, record) ?? '-';
				if (
					rendered === '[object Object]' &&
					raw !== null &&
					raw !== undefined
				) {
					rendered = { json: JSON.stringify(raw, jsonReplacer, 2) };
				}
				return {
					kind: 'value' as const,
					key: col.key,
					label: col.header,
					rendered
				};
			});
	});
</script>

<div class={cn('relative space-y-4 p-4', className)}>
	<div class="pr-8">
		<h3 class="text-sm font-semibold text-foreground">{title}</h3>
		<p class="mt-0.5 truncate font-mono text-xs text-muted-foreground">
			{alias || record.id || '—'}
		</p>
	</div>

	{#if endpoints.length > 0}
		<ProtocolEndpoints {endpoints} {alias} compact />
	{/if}

	<dl class="divide-y divide-border">
		{#each rows as row (row.key)}
			<div class="grid grid-cols-[9rem_minmax(0,1fr)] gap-x-3 py-2">
				<dt class="pt-0.5 text-xs break-words text-muted-foreground">
					{row.label}
				</dt>
				<dd class="min-w-0 text-sm break-words text-foreground">
					{#if row.kind === 'foreignKey'}
						{@const Icon = navIconFor(row.mapping)}
						{@const names = foreignKeyDisplayValues[row.key]}
						{#if row.values.length > 0}
							<div class="flex flex-wrap items-center gap-1">
								{#each row.values as value (String(value))}
									{@const fkRoute = fkPath(row.mapping, value)}
									{@const label = names?.[String(value)] ?? String(value)}
									{#if fkRoute}
										<a
											href={resolve(fkRoute)}
											onclick={(e) => e.stopPropagation()}
											class={cn(
												buttonVariants({ variant: 'outline' }),
												'h-6 max-w-full gap-1 px-2 text-xs font-normal'
											)}
										>
											{#if Icon}<Icon class="h-3 w-3 shrink-0" />{/if}
											<span class="truncate">{label}</span>
										</a>
									{:else}
										<span
											class="inline-flex h-6 max-w-full items-center gap-1 rounded-md border px-2 text-xs"
										>
											{#if Icon}<Icon class="h-3 w-3 shrink-0" />{/if}
											<span class="truncate">{label}</span>
										</span>
									{/if}
								{/each}
							</div>
						{:else}
							<span class="text-muted-foreground">-</span>
						{/if}
					{:else if typeof row.rendered === 'object' && 'component' in row.rendered}
						{@const Cell = row.rendered.component}
						<Cell {...row.rendered.props} />
					{:else if typeof row.rendered === 'object' && 'json' in row.rendered}
						<pre
							class="max-h-48 overflow-auto rounded-md bg-muted p-2 font-mono text-[11px] whitespace-pre-wrap">{row
								.rendered.json}</pre>
					{:else}
						<span class={row.key === 'id' ? 'font-mono text-xs' : undefined}
							>{row.rendered}</span
						>
					{/if}
				</dd>
			</div>
		{/each}
	</dl>
</div>
