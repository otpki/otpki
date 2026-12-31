<script lang="ts">
	import type { ExportModel } from '#lib/utils/export-data';

	let {
		title,
		models,
		total
	}: {
		title: string;
		models: ExportModel[];
		total: number;
	} = $props();
</script>

<div class="space-y-2">
	<span class="block text-sm font-medium">{title}</span>
	<div class="overflow-hidden rounded-md border">
		<ul class="divide-y">
			{#each models as m (m.key)}
				<li class="flex items-center justify-between px-3 py-1.5 text-sm">
					<span class="truncate">{m.label}</span>
					<span class="text-muted-foreground tabular-nums">
						{m.count.toLocaleString()}
					</span>
				</li>
			{/each}
		</ul>
		<div
			class="flex items-center justify-between border-t bg-muted/50 px-3 py-2 text-sm font-medium"
		>
			<span>Total</span>
			<span class="tabular-nums">{total.toLocaleString()}</span>
		</div>
	</div>
</div>
