<script lang="ts">
	import type { SuperForm } from 'sveltekit-superforms';

	import { Label } from '#lib/components/shadcn/ui/label';

	import type { ProtocolEndpoint } from './endpoints';
	import ProtocolEndpoints from './ProtocolEndpoints.svelte';

	/**
	 * Display-only form "field" that renders the endpoints a protocol
	 * configuration is served at. Wire it in through `extraFields` on
	 * FormOptions; the alias resolves live from the bound form's name field.
	 */
	interface Props {
		form: SuperForm<Record<string, unknown>>;
		endpoints?: ProtocolEndpoint[];
		/** Form field holding the alias, defaults to `name`. */
		aliasField?: string;
		label?: string;
		description?: string;
		// Bound by FormField's custom component contract; intentionally unused
		// so nothing is ever written back into the form data.
		value?: unknown;
	}

	let {
		form,
		endpoints = [],
		aliasField = 'name',
		label,
		description,

		value = $bindable()
	}: Props = $props();

	const { form: formData } = form;
	const alias = $derived.by(() => {
		const raw = $formData?.[aliasField];
		return typeof raw === 'string' ? raw : '';
	});
</script>

<div class="w-full space-y-2">
	{#if label}
		<Label class="text-sm font-medium">{label}</Label>
	{/if}
	<ProtocolEndpoints {endpoints} {alias} compact />
	{#if description}
		<p class="text-xs text-muted-foreground">{description}</p>
	{/if}
</div>
