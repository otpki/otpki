<script lang="ts">
	import { Toaster as Sonner, type ToasterProps as SonnerProps } from "svelte-sonner";

	import { getPreferencesContext } from "#lib/stores/preferences.svelte";

	let { ...restProps }: SonnerProps = $props();

	const prefs = getPreferencesContext();
	const theme = $derived(prefs.get('theme'));
</script>

<Sonner
	{theme}
	class="toaster group"
	style="--normal-bg: var(--color-popover); --normal-text: var(--color-popover-foreground); --normal-border: var(--color-border);"
	{...restProps}
/>
