<script lang="ts">
	import type { ForeignKeyMapping } from '#lib/types/components/table.svelte';
	import { items } from '#lib/types/navigation/navbar';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import type { Path } from '$app/types';

	import Button from '../shadcn/ui/button/button.svelte';

	interface Props {
		value: unknown;
		mapping: ForeignKeyMapping;
		maxDisplay?: number;
	}

	let { value, mapping, maxDisplay = 2 }: Props = $props();

	let PageInfo = mapping.path
		? items.find(
				(i) =>
					i.title !== 'Home' && i.url && mapping.path!.indexOf(i.url[0]) != -1
			)
		: undefined;

	function toId(v: unknown): unknown {
		if (v && typeof v === 'object') {
			const record = v as Record<string, unknown>;
			const searchField = mapping.searchField || mapping.field || 'id';
			return record[searchField] ?? record.id;
		}
		return v;
	}

	const isArray = $derived(Array.isArray(value));
	const values = $derived(
		(isArray ? (value as unknown[]) : value ? [value] : []).map(toId)
	);
	const displayValues = $derived(values.slice(0, maxDisplay));

	function toDisplayValue(v: unknown): string {
		if (v === null || v === undefined) return '';
		return mapping.displayValues?.[String(v)] ?? String(v);
	}

	function handleClick(event: MouseEvent, singleValue: unknown) {
		event.stopImmediatePropagation();
		if (singleValue !== null && singleValue !== undefined) {
			const filterValue = String(singleValue);
			// mapping.path may be passed raw (/certificate-authorities) or already
			// resolved with the app base (/ui/certificate-authorities); normalize to
			// a base-relative path so resolve() produces the right url either way.
			const path =
				resolve('') && mapping.path.startsWith(resolve(`/`.slice(1)))
					? mapping.path.slice(resolve('').length)
					: mapping.path;

			const separator = path.includes('?') ? '&' : '?';
			const searchField = mapping.searchField || mapping.field || 'id';
			const params = `col=${encodeURIComponent(searchField)}&op=EQUALS&val=${encodeURIComponent(filterValue)}`;
			const url = resolve(`${path}${separator}${params}` as Path);

			// THIS IS A SVELTE-5 BUG, FAILS TO FORCE THE STATE INIT FOR ANY ARBITRARY PAGE, IF WE ARE ON THAT PAGE
			if (page.url.pathname.includes(path.split('?')[0])) {
				window.location.href = url;
			}

			goto(url);
		}
	}
</script>

<div class="w-full content-center text-center">
	{#if values.length > 0}
		{#if isArray}
			<div class="flex flex-col items-center justify-center gap-1">
				{#each displayValues as val (String(val))}
					<Button
						variant="outline"
						onclick={(e) => handleClick(e, val)}
						type="button"
						class="h-6 px-2 text-xs"
					>
						{#if PageInfo?.icon}
							<PageInfo.icon class="h-3 w-3" />
						{/if}
						{toDisplayValue(val)}
					</Button>
				{/each}
				{#if maxDisplay < values.length}
					{values.length - maxDisplay} more...
				{/if}
			</div>
		{:else}
			<Button
				variant="outline"
				onclick={(e) => handleClick(e, values[0])}
				type="button"
				class="w-xsm text-center"
			>
				{#if PageInfo?.icon}
					<PageInfo.icon />
				{/if}
				{toDisplayValue(values[0])}
			</Button>
		{/if}
	{:else}
		-
	{/if}
</div>
