<script lang="ts">
	import type { Snippet } from 'svelte';

	import { Skeleton } from '#lib/components/shadcn/ui/skeleton';

	let {
		text,
		error,
		headerActions
	}: {
		text?: string;
		error?: string;
		headerActions?: Snippet;
	} = $props();
</script>

<div class="relative flex h-full w-full flex-col align-middle">
	{#if headerActions}
		<div class="w-full justify-between">
			<div class="flex flex-1 flex-row-reverse items-end gap-2">
				<div class="flex items-center gap-2">
					{@render headerActions()}
				</div>
			</div>
		</div>
	{/if}
	<div class="relative flex flex-1 flex-col overflow-auto pt-4">
		{#if error}
			<div
				class="pointer-events-none absolute inset-0 z-10 flex items-center justify-center"
			>
				<div
					class="rounded-lg border bg-background/95 px-6 py-4 shadow-sm backdrop-blur-sm"
				>
					<h3 class="text-sm font-medium text-red-800">{error}</h3>
					{#if text}
						<p class="mt-2 text-center text-sm text-red-700">{text}</p>
					{/if}
				</div>
			</div>
		{:else if text}
			<div
				class="pointer-events-none absolute inset-0 z-10 flex items-center justify-center"
			>
				<div
					class="rounded-lg border bg-background/95 px-6 py-4 shadow-sm backdrop-blur-sm"
				>
					<p class="text-center font-medium text-muted-foreground">{text}</p>
				</div>
			</div>
		{/if}

		<div class="flex h-full flex-col gap-4">
			<!-- Header skeleton -->
			<div class="flex gap-4">
				<Skeleton class="h-24 flex-1" />
			</div>

			<!-- Table rows - repeat pattern to fill container -->
			<div class="flex h-full flex-1 flex-col gap-4">
				<!-- Generate enough rows to fill the viewport -->
				<!-- eslint-disable-next-line svelte/require-each-key -->
				{#each Array(9) as _, i}
					<div class="flex h-full gap-4">
						<Skeleton class="h-5 flex-1" />
						<Skeleton class="h-{i % 2 ? '7' : '4'} flex-1" />
						<Skeleton class="h-5 flex-1" />
						<Skeleton class="h-{i % 2 ? '8' : '5'} w-24" />
					</div>
				{/each}
			</div>
		</div>
	</div>
</div>
