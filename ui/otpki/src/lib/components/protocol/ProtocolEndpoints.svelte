<script lang="ts">
	import { Check, ChevronDown, ChevronUp, Copy, Globe } from '@lucide/svelte';
	import { slide } from 'svelte/transition';
	import { toast } from 'svelte-sonner';

	import { cn } from '#lib/utils/shadcn';

	import type { ProtocolEndpoint } from './endpoints';

	interface Props {
		endpoints: ProtocolEndpoint[];
		/**
		 * Value substituted for the `{alias}` path token (the protocol
		 * configuration name). When empty a `<alias>` placeholder is shown.
		 */
		alias?: string;
		title?: string;
		description?: string;
		/** Tighter padding for embedding inside forms. */
		compact?: boolean;
		class?: string;
	}

	let {
		endpoints,
		alias = '',
		title,
		description,
		compact = false,
		class: className
	}: Props = $props();

	const primaryEndpoints = $derived(endpoints.filter((e) => !e.secondary));
	const secondaryEndpoints = $derived(endpoints.filter((e) => e.secondary));
	let showAll = $state(false);

	type PathPart = { text: string; kind: 'static' | 'alias' | 'param' };

	function pathParts(path: string): PathPart[] {
		return path
			.split(/(\{[^}]+\})/g)
			.filter(Boolean)
			.map((part) => {
				if (part === '{alias}') {
					return { text: alias || '<alias>', kind: 'alias' };
				}
				if (part.startsWith('{') && part.endsWith('}')) {
					return { text: `<${part.slice(1, -1)}>`, kind: 'param' };
				}
				return { text: part, kind: 'static' };
			});
	}

	function resolvedPath(path: string): string {
		return pathParts(path)
			.map((p) => p.text)
			.join('');
	}

	let copiedPath = $state<string | null>(null);
	let copiedTimer: ReturnType<typeof setTimeout> | undefined;

	function copyPath(path: string) {
		const value = resolvedPath(path);
		navigator.clipboard.writeText(value);
		toast.success('Copied to clipboard', { description: value });
		copiedPath = path;
		clearTimeout(copiedTimer);
		copiedTimer = setTimeout(() => (copiedPath = null), 2000);
	}

	const methodOrder = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'];
	const orderedMethods = (methods?: string[]) =>
		(methods ?? [])
			.slice()
			.sort((a, b) => methodOrder.indexOf(a) - methodOrder.indexOf(b));

	const methodClasses: Record<string, string> = {
		GET: 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400',
		HEAD: 'bg-slate-500/10 text-slate-600 dark:text-slate-400',
		POST: 'bg-blue-500/10 text-blue-700 dark:text-blue-400',
		PUT: 'bg-amber-500/10 text-amber-700 dark:text-amber-400',
		PATCH: 'bg-orange-500/10 text-orange-700 dark:text-orange-400',
		DELETE: 'bg-red-500/10 text-red-700 dark:text-red-400'
	};
</script>

{#snippet endpointRow(endpoint: ProtocolEndpoint)}
	<li
		class={cn(
			'flex items-center gap-3 transition-colors hover:bg-muted/40',
			compact ? 'px-3 py-2' : 'px-4 py-2.5'
		)}
	>
		<div class="flex shrink-0 items-center gap-1">
			{#each orderedMethods(endpoint.methods) as method (method)}
				<span
					class={cn(
						'rounded px-1.5 py-px font-mono text-[10px] font-semibold tracking-wide',
						methodClasses[method] ?? 'bg-muted text-muted-foreground'
					)}
				>
					{method}
				</span>
			{/each}
		</div>
		<div class="min-w-0 flex-1">
			<code
				class="block truncate font-mono text-xs text-foreground"
				title={resolvedPath(endpoint.path)}
			>
				{#each pathParts(endpoint.path) as part, i (i)}
					{#if part.kind === 'alias'}
						<span
							class={cn(
								'font-semibold',
								alias ? 'text-primary' : 'text-amber-600 dark:text-amber-400'
							)}>{part.text}</span
						>
					{:else if part.kind === 'param'}
						<span class="text-amber-600 dark:text-amber-400">{part.text}</span>
					{:else}
						{part.text}
					{/if}
				{/each}
			</code>
			{#if endpoint.label || endpoint.description}
				<p class="mt-0.5 truncate text-[11px] text-muted-foreground">
					{endpoint.label}{#if endpoint.label && endpoint.description}
						&middot;
					{/if}{endpoint.description}
				</p>
			{/if}
		</div>
		<button
			type="button"
			class="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
			title="Copy endpoint path"
			aria-label="Copy endpoint path"
			onclick={() => copyPath(endpoint.path)}
		>
			{#if copiedPath === endpoint.path}
				<Check class="h-3.5 w-3.5 text-green-500" />
			{:else}
				<Copy class="h-3.5 w-3.5" />
			{/if}
		</button>
	</li>
{/snippet}

{#if endpoints.length > 0}
	<div
		class={cn('overflow-hidden rounded-lg border bg-card shadow-xs', className)}
	>
		{#if title || description}
			<div
				class={cn('border-b bg-muted/30', compact ? 'px-3 py-2' : 'px-4 py-3')}
			>
				<div class="flex items-center gap-2">
					<Globe class="h-4 w-4 shrink-0 text-muted-foreground" />
					{#if title}
						<h3 class="text-sm font-semibold text-foreground">
							{title}
						</h3>
					{/if}
				</div>
				{#if description}
					<p class="mt-0.5 text-xs text-muted-foreground">
						{description}
					</p>
				{/if}
			</div>
		{/if}
		<ul class="divide-y divide-border/60">
			{#each primaryEndpoints as endpoint (endpoint.path)}
				{@render endpointRow(endpoint)}
			{/each}
		</ul>
		{#if secondaryEndpoints.length > 0}
			{#if showAll}
				<ul
					class="divide-y divide-border/60 border-t"
					transition:slide={{ duration: 200 }}
				>
					{#each secondaryEndpoints as endpoint (endpoint.path)}
						{@render endpointRow(endpoint)}
					{/each}
				</ul>
			{/if}
			<div class="border-t px-4 py-1.5">
				<button
					type="button"
					class="flex items-center gap-1 text-xs text-muted-foreground transition-colors hover:text-foreground"
					onclick={() => (showAll = !showAll)}
				>
					{#if showAll}
						<ChevronUp class="h-3.5 w-3.5" />
						Show fewer endpoints
					{:else}
						<ChevronDown class="h-3.5 w-3.5" />
						Show all endpoints ({secondaryEndpoints.length} more)
					{/if}
				</button>
			</div>
		{/if}
	</div>
{/if}
