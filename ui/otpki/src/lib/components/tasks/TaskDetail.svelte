<script lang="ts">
	import { ChevronRight } from '@lucide/svelte';

	import {
		Collapsible,
		CollapsibleContent,
		CollapsibleTrigger
	} from '#lib/shadcn/collapsible';
	import { formatFieldLabel, parseProtoTime } from '#lib/utils';
	import type { TaskLogEntry } from '#proto/otpki/common/core/task_log/v1/task_log_pb';

	let {
		entry
	}: {
		entry: TaskLogEntry;
	} = $props();

	const camelToLabel = (k: string | null) => (k ? formatFieldLabel(k) : '');

	const isObject = (val: unknown): val is Record<string, unknown> => {
		return typeof val === 'object' && val !== null && !Array.isArray(val);
	};
	const renderResponse = (resp: TaskLogEntry | null) => {
		if (!resp) {
			return;
		}
		const entries = [];
		for (const [k, v] of Object.entries(resp)) {
			if (k.startsWith('$') || k === 'password' || k === 'commonSharedSecret') {
				continue;
			} else if (k.endsWith('At') && isObject(v)) {
				entries.push([k, parseProtoTime(v)]);
			} else {
				entries.push([k, v]);
			}
		}
		return entries;
	};
	const data = $derived(renderResponse(entry));
</script>

<div class="relative">
	{#if data}
		<div>
			{#each data as [key, value] (key)}
				<div class="m-3">
					{#if String(value).length > 360}
						<Collapsible>
							<CollapsibleTrigger class="flex items-center justify-items-start">
								<ChevronRight
									class="h-4 w-4 transition-transform duration-200 in-data-[state=open]:rotate-90"
								/>
								<div class="text-muted-foreground">
									{camelToLabel(key as string)}
								</div>
							</CollapsibleTrigger>
							<CollapsibleContent>
								<p class="font-mono text-xs break-all">
									{String(value)}
								</p>
							</CollapsibleContent>
						</Collapsible>
					{:else}
						<span class="text-muted-foreground"
							>{camelToLabel(key as string)}</span
						>
						{#if String(value).includes('\n')}
							{#each String(value).split('\n') as line, i (i)}
								<p class="font-mono text-xs break-all">
									{String(line)}
								</p>
							{/each}
						{:else}
							<p class="font-mono text-xs break-all">
								{String(value)}
							</p>
						{/if}
					{/if}
				</div>
			{/each}
		</div>
	{/if}
</div>
