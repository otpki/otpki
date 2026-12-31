<script lang="ts">
	let {
		header,
		subHeader
	}: {
		header: string;
		subHeader?: string;
	} = $props();
</script>

<span class="inline-flex items-center gap-1">
	<span>{header}</span>
	{#if subHeader}
		<span
			class="font-mono text-[11px] font-normal tracking-tight text-muted-foreground/60"
		>
			/ {subHeader}
		</span>
	{/if}
</span>
