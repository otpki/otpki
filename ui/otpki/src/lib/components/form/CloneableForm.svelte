<script
	lang="ts"
	generics="GetReq extends DescMessage, GetRes extends DescMessage, TEntity extends { id: string }"
>
	import type {
		DescMessage,
		DescMethodUnary,
		MessageInitShape,
		MessageShape
	} from '@bufbuild/protobuf';
	import type { Component } from 'svelte';

	import { createQuery } from '#lib/pki-query';
	import { page } from '$app/state';

	interface Props {
		form: Component<{ mode: 'create' | 'update'; initialValues?: TEntity }>;
		getMethod: DescMethodUnary<GetReq, GetRes>;
		dataExtractor: (response: MessageShape<GetRes>) => TEntity | undefined;
		entityName?: string;
		// Field on the entity that gets the " (Copy)" suffix, defaults to 'name'
		nameField?: string;
		// Suffix appended to the cloned nameField value, defaults to ' (Copy)'.
		// Pass a URL-safe suffix like '-copy' when the field's format is restricted.
		nameSuffix?: string;
		// Fields to drop from the cloned seed, e.g. server-hashed secrets that
		// would be re-hashed on create or read-only flags that bypass validation.
		omitFields?: string[];
	}

	let {
		form: Form,
		getMethod,
		dataExtractor,
		entityName = 'data',
		nameField = 'name',
		nameSuffix = ' (Copy)',
		omitFields = []
	}: Props = $props();

	// Seed form w/ ?from=<id>
	const fromId = $derived(page.url.searchParams.get('from') ?? '');
	const cloneQuery = $derived(
		fromId
			? createQuery(getMethod, {
					id: fromId
				} as unknown as MessageInitShape<GetReq>)
			: null
	);
	const initialValues = $derived.by(() => {
		const src = cloneQuery?.data ? dataExtractor(cloneQuery.data) : undefined;
		if (!src) return undefined;
		const seeded: Record<string, unknown> = {
			...(src as Record<string, unknown>),
			id: ''
		};
		for (const field of omitFields) {
			delete seeded[field];
		}
		const name = seeded[nameField];
		seeded[nameField] =
			typeof name === 'string' && name ? `${name}${nameSuffix}` : '';
		return seeded as TEntity;
	});
</script>

{#if fromId && cloneQuery}
	{#if cloneQuery.isPending}
		<div class="p-8 text-muted-foreground">Cloning {entityName}...</div>
	{:else if cloneQuery.error}
		<div class="p-4 text-red-600">
			Failed to clone {entityName}: {cloneQuery.error.message}
		</div>
	{:else if initialValues}
		<Form mode="create" {initialValues} />
	{/if}
{:else}
	<Form mode="create" />
{/if}
