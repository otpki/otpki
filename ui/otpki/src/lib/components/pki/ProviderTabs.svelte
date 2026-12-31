<script lang="ts">
	import { Tabs, TabsList, TabsTrigger } from '#lib/components/shadcn/ui/tabs';

	interface Props {
		value?: string;
		onchange?: (value: string) => void;
		options?: Record<string, string>;
		disabled?: boolean;
		label?: string;
		description?: string;
	}

	let {
		value = $bindable(''),
		onchange,
		options = {},
		disabled = false,
		label,
		description
	}: Props = $props();

	function selectProvider(providerId: string) {
		if (disabled || providerId === value) return;
		value = providerId;
		onchange?.(providerId);
	}
</script>

<div class="space-y-2 px-4">
	{#if label}
		<div class="flex items-center gap-2">
			<span class="text-sm font-medium text-foreground">{label}</span>
		</div>
	{/if}
	{#if description}
		<p class="text-xs text-muted-foreground">{description}</p>
	{/if}
	<Tabs {value} onValueChange={selectProvider}>
		<TabsList>
			{#each Object.entries(options) as [labelText, providerId] (providerId)}
				<TabsTrigger value={providerId} {disabled}>
					{labelText}
				</TabsTrigger>
			{/each}
		</TabsList>
	</Tabs>
</div>
