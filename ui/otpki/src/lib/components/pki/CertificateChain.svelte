<script lang="ts">
	import { ChevronDown, Shield, User } from '@lucide/svelte';
	import type { Snippet } from 'svelte';

	import type {
		ParsedCertificate,
		ParsedName
	} from '#lib/utils/certificate-parser';

	interface ChainNode {
		cert: ParsedCertificate | null;
		label: string;
		isThisCert?: boolean;
		selectable?: boolean;
		id?: string;
	}

	interface Props {
		nodes: ChainNode[];
		connected?: boolean;
		onSelect?: (node: ChainNode, index: number) => void;
		actions?: Snippet<[ChainNode, number]>;
	}

	let { nodes, connected = true, onSelect, actions }: Props = $props();

	// Resolve readable name for a subject/issuer
	function resolveName(name: ParsedName | undefined): {
		text: string;
		missing: boolean;
	} {
		const candidate =
			name?.commonName ||
			name?.organization?.join(', ') ||
			name?.organizationalUnit?.join(', ') ||
			name?.emailAddress ||
			name?.raw;

		if (candidate && candidate.trim().length > 0) {
			return { text: candidate, missing: false };
		}
		return { text: '', missing: true };
	}
</script>

<div class={connected ? 'space-y-8' : 'space-y-4'}>
	{#each nodes as node, index (`${node.cert?.serialNumber ?? 'cert'}-${index}`)}
		{@const clickable = !!onSelect && node.selectable !== false}
		<div class="relative">
			{#if clickable}
				<div
					class="cursor-pointer rounded-lg border bg-card p-4 transition-colors hover:bg-muted/50"
					role="button"
					tabindex={0}
					onclick={() => onSelect?.(node, index)}
					onkeydown={(e: KeyboardEvent) => {
						if (e.key === 'Enter' || e.key === ' ') {
							e.preventDefault();
							onSelect?.(node, index);
						}
					}}
				>
					{@render cardBody(node, index)}
				</div>
			{:else}
				<div class="rounded-lg border bg-card p-4">
					{@render cardBody(node, index)}
				</div>
			{/if}

			{#if connected && index < nodes.length - 1}
				<div class="absolute top-full left-1/2 -translate-x-1/2 transform">
					<div class="flex flex-col items-center">
						<ChevronDown class="h-4 w-4 text-muted-foreground" />
						<div class="h-2 w-0.5 bg-muted-foreground"></div>
					</div>
				</div>
			{/if}
		</div>
	{/each}
</div>

{#snippet metaRow(
	label: string,
	value: string,
	opts?: { mono?: boolean; missing?: boolean }
)}
	<div class="flex items-baseline gap-2">
		<span class="w-12 shrink-0 text-muted-foreground/60">{label}</span>
		<span
			class={`min-w-0 flex-1 truncate ${opts?.mono ? 'font-mono' : ''} ${
				opts?.missing ? 'text-muted-foreground/70 italic' : ''
			}`}
			title={opts?.missing ? undefined : value}
		>
			{value}
		</span>
	</div>
{/snippet}

{#snippet cardBody(node: ChainNode, index: number)}
	{@const cert = node.cert}
	{@const expired = cert?.validity.isExpired ?? false}
	{@const subject = resolveName(cert?.subject)}
	{@const issuer = resolveName(cert?.issuer)}
	<div class="flex items-start justify-between gap-3">
		<div class="flex min-w-0 flex-1 items-center gap-3">
			<div
				class="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-primary text-primary-foreground"
			>
				{#if cert?.isCA}
					<Shield class="h-5 w-5" />
				{:else}
					<User class="h-5 w-5" />
				{/if}
			</div>
			<div class="min-w-0 flex-1">
				<div class="mb-1 flex min-w-0 items-center gap-2">
					{#if !cert}
						<div
							class="truncate text-sm font-medium text-muted-foreground/70 italic"
						>
							Unparseable certificate
						</div>
					{:else if subject.missing}
						<div
							class="truncate text-sm font-medium text-muted-foreground/70 italic"
						>
							No subject name
						</div>
					{:else}
						<div class="truncate text-sm font-medium" title={subject.text}>
							{subject.text}
						</div>
					{/if}
					<div class="flex shrink-0 gap-1">
						{#if node.isThisCert}
							<div
								class="rounded bg-purple-100 px-1.5 py-0.5 text-xs font-medium text-purple-800"
							>
								This Cert
							</div>
						{/if}
						<div
							class={`rounded px-1.5 py-0.5 text-xs font-medium ${
								cert?.isCA
									? 'bg-green-100 text-green-800'
									: 'bg-blue-100 text-blue-800'
							}`}
						>
							{node.label}
						</div>
					</div>
				</div>
				<div class="space-y-0.5 text-xs text-muted-foreground">
					{#if node.id}
						{@render metaRow('ID', node.id, { mono: true })}
					{/if}
					{#if cert}
						{@render metaRow('Serial', cert.serialNumber, { mono: true })}
						{@render metaRow(
							'Issuer',
							issuer.missing ? 'No issuer name' : issuer.text,
							{ missing: issuer.missing }
						)}
					{/if}
				</div>
			</div>
		</div>
		<div class="flex shrink-0 items-center gap-2">
			{#if expired}
				<div class="flex items-center gap-1">
					<Shield class="h-4 w-4 text-red-500" />
					<span class="text-xs text-red-500"> Expired </span>
				</div>
			{/if}
			{#if actions}
				{@render actions(node, index)}
			{/if}
		</div>
	</div>

	{#if cert}
		<div class="mt-3 text-xs">
			<div
				class="mb-1 flex items-center justify-between text-muted-foreground/60"
			>
				<span>Issued</span>
				<span>Expires</span>
			</div>
			<div class="flex items-center gap-1.5">
				<span class="shrink-0 font-mono whitespace-nowrap">
					{cert.validity.notBefore.toLocaleDateString()}
				</span>
				<span class="h-1.5 w-1.5 shrink-0 rounded-full bg-muted-foreground/40"
				></span>
				<span class="flex-1 border-t border-dotted border-muted-foreground/40"
				></span>
				<span
					class={`h-1.5 w-1.5 shrink-0 rounded-full ${expired ? 'bg-red-500' : 'bg-muted-foreground/40'}`}
				></span>
				<span
					class={`shrink-0 font-mono whitespace-nowrap ${expired ? 'text-red-500' : ''}`}
				>
					{cert.validity.notAfter.toLocaleDateString()}
				</span>
			</div>
		</div>
	{/if}
{/snippet}
