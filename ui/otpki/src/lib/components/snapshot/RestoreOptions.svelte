<script lang="ts">
	import * as RadioGroup from '#lib/components/shadcn/ui/radio-group';
	import { Switch } from '#lib/components/shadcn/ui/switch';
	import {
		type ConflictStrategyKey,
		STRATEGY_OPTIONS
	} from '#lib/utils/export-data';

	let {
		strategy = $bindable('error'),
		dryRun = $bindable(false)
	}: {
		strategy?: ConflictStrategyKey;
		dryRun?: boolean;
	} = $props();

	const uid = $props.id();
</script>

<div class="space-y-2">
	<span class="block text-sm font-medium">On conflict</span>
	<RadioGroup.Root bind:value={strategy} class="gap-2">
		{#each STRATEGY_OPTIONS as opt (opt.value)}
			<label
				for={`${uid}-conflict-${opt.value}`}
				class="flex cursor-pointer items-start gap-3 rounded-md border p-3 transition-colors hover:bg-muted/50 has-data-[state=checked]:border-primary/40 has-data-[state=checked]:bg-primary/5"
			>
				<RadioGroup.Item
					id={`${uid}-conflict-${opt.value}`}
					value={opt.value}
					class="mt-0.5"
				/>
				<span class="space-y-1">
					<span class="block text-sm leading-none font-medium">
						{opt.label}
					</span>
					<span class="block text-xs text-muted-foreground">
						{opt.description}
					</span>
				</span>
			</label>
		{/each}
	</RadioGroup.Root>
</div>

<label
	for={`${uid}-dry-run`}
	class="flex cursor-pointer items-start gap-3 rounded-md border p-3 transition-colors hover:bg-muted/50 has-data-[state=checked]:border-primary/40 has-data-[state=checked]:bg-primary/5"
>
	<Switch id={`${uid}-dry-run`} bind:checked={dryRun} class="mt-0.5" />
	<span class="space-y-1">
		<span class="block text-sm leading-none font-medium">Dry run</span>
		<span class="block text-xs text-muted-foreground">
			Simulate the operation without making any persisted changes.
		</span>
	</span>
</label>
