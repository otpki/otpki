<script lang="ts">
	import { CircleAlert } from '@lucide/svelte';

	import * as Alert from '#lib/components/shadcn/ui/alert';
	import { formatFieldLabel } from '#lib/utils/protobuf-forms';
	import type { ImportResult } from '#proto/otpki/common/core/importer/v1/importer_pb';

	let { result }: { result: ImportResult } = $props();
</script>

<div class="space-y-3">
	<Alert.Root>
		<CircleAlert class="size-4" />
		<Alert.Title>
			{result.dryRun
				? 'Dry run performed, no changes applied'
				: 'Restore applied'}
		</Alert.Title>
		<Alert.Description>
			{result.dryRun
				? 'The snapshot import was simulated. See below for summary of expected changes if imported.'
				: 'The snapshot was imported. See below for summary of changes made during import.'}
		</Alert.Description>
	</Alert.Root>
	{#if result.models.length > 0}
		<div class="overflow-hidden rounded-md border">
			<div
				class="grid grid-cols-[1fr_3.25rem_3.25rem_3.5rem_3.25rem] gap-x-2 border-b bg-muted/50 px-3 py-2 text-xs font-medium"
			>
				<span>Model</span>
				<span class="text-right">Ins</span>
				<span class="text-right">Skip</span>
				<span class="text-right">Repl</span>
				<span class="text-right">Del</span>
			</div>
			<ul class="divide-y">
				{#each result.models as m (m.model)}
					<li class="px-3 py-1.5">
						<div
							class="grid grid-cols-[1fr_3.25rem_3.25rem_3.5rem_3.25rem] gap-x-2 text-sm"
						>
							<span class="truncate">{formatFieldLabel(m.model)}</span>
							<span class="text-right tabular-nums">
								{Number(m.inserted).toLocaleString()}
							</span>
							<span class="text-right text-muted-foreground tabular-nums">
								{Number(m.skipped).toLocaleString()}
							</span>
							<span class="text-right text-muted-foreground tabular-nums">
								{Number(m.replaced).toLocaleString()}
							</span>
							<span class="text-right text-muted-foreground tabular-nums">
								{Number(m.deleted).toLocaleString()}
							</span>
						</div>
						{#each m.messages as msg, i (i)}
							<p class="mt-1 text-xs text-muted-foreground">{msg}</p>
						{/each}
					</li>
				{/each}
			</ul>
		</div>
	{:else}
		<p class="text-sm text-muted-foreground">No models were affected.</p>
	{/if}
</div>
