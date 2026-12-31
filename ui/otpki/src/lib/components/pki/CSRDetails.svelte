<script lang="ts">
	import {
		Building,
		ChevronRight,
		FileText,
		FingerprintPattern,
		Hash,
		Key,
		Lock
	} from '@lucide/svelte';

	import { Badge } from '#lib/components/shadcn/ui/badge';
	import {
		Collapsible,
		CollapsibleContent,
		CollapsibleTrigger
	} from '#lib/components/shadcn/ui/collapsible';
	import { Separator } from '#lib/components/shadcn/ui/separator';
	import type { ParsedCSR, ParsedExtension } from '#lib/utils/csr-parser';

	interface Props {
		csr: ParsedCSR;
		csrId?: string;
	}

	let { csr, csrId }: Props = $props();

	function renderExtensionValue(ext: ParsedExtension): string | undefined {
		const value = ext.value;

		if (typeof value === 'string') {
			return value;
		}

		if (Array.isArray(value)) {
			if (value.length === 0) return undefined;

			// Check if it's an array of strings
			if (typeof value[0] === 'string') {
				return value.join(', ');
			}

			// SAN entries
			if (value[0] && typeof value[0] === 'object' && 'type' in value[0]) {
				return value
					.map((v: { type: string; value: string }) => `${v.type}: ${v.value}`)
					.join('\n');
			}
		}

		if (value && typeof value === 'object') {
			// Basic Constraints
			if ('isCA' in value) {
				const bc = value as { isCA: boolean; pathLength?: number };
				let result = `CA: ${bc.isCA ? 'Yes' : 'No'}`;
				if (bc.pathLength !== undefined) {
					result += `, Path Length: ${bc.pathLength}`;
				}
				return result;
			}
		}

		return undefined;
	}
</script>

<div class="space-y-4">
	<!-- Header with badges -->
	<div class="flex flex-wrap items-center gap-2">
		<Badge variant="outline">PKCS#10 CSR</Badge>
		<Badge variant="secondary">v{csr.version}</Badge>
	</div>

	<!-- Basic Info -->
	<div>
		<h3 class="text-lg font-semibold">
			{csr.subject.commonName || 'Unknown'}
		</h3>
		{#if csrId}
			<p class="text-sm text-muted-foreground">
				CSR ID: {csrId}
			</p>
		{/if}
	</div>

	<Separator />

	<!-- Subject -->
	<Collapsible open={true}>
		<CollapsibleTrigger class="group flex w-full items-center gap-2 text-left">
			<ChevronRight
				class="h-4 w-4 transition-transform duration-200 group-data-[state=open]:rotate-90"
			/>
			<Building class="h-4 w-4" />
			<span class="font-medium">Subject</span>
		</CollapsibleTrigger>
		<CollapsibleContent>
			<div class="mt-2 space-y-1 pl-6 text-sm">
				{#if csr.subject.commonName}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Common Name:</span>
						<span class="font-mono text-xs break-all"
							>{csr.subject.commonName}</span
						>
					</div>
				{/if}
				{#if csr.subject.organization?.length}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Organization:</span>
						<span class="font-mono text-xs break-all"
							>{csr.subject.organization.join(', ')}</span
						>
					</div>
				{/if}
				{#if csr.subject.organizationalUnit?.length}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Org. Unit:</span>
						<span class="font-mono text-xs break-all"
							>{csr.subject.organizationalUnit.join(', ')}</span
						>
					</div>
				{/if}
				{#if csr.subject.country?.length}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Country:</span>
						<span class="font-mono text-xs"
							>{csr.subject.country.join(', ')}</span
						>
					</div>
				{/if}
				{#if csr.subject.state?.length}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">State/Province:</span>
						<span class="font-mono text-xs">{csr.subject.state.join(', ')}</span
						>
					</div>
				{/if}
				{#if csr.subject.locality?.length}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Locality:</span>
						<span class="font-mono text-xs"
							>{csr.subject.locality.join(', ')}</span
						>
					</div>
				{/if}
				{#if csr.subject.emailAddress}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Email:</span>
						<span class="font-mono text-xs">{csr.subject.emailAddress}</span>
					</div>
				{/if}
			</div>
		</CollapsibleContent>
	</Collapsible>

	<!-- Details -->
	<Collapsible open={true}>
		<CollapsibleTrigger class="group flex w-full items-center gap-2 text-left">
			<ChevronRight
				class="h-4 w-4 transition-transform duration-200 group-data-[state=open]:rotate-90"
			/>
			<Hash class="h-4 w-4" />
			<span class="font-medium">Additional Details</span>
		</CollapsibleTrigger>
		<CollapsibleContent>
			<div class="mt-2 space-y-1 pl-6 text-sm">
				<div class="grid grid-cols-[140px_1fr] gap-2">
					<span class="text-muted-foreground">Version:</span>
					<span class="font-mono text-xs">PKCS#10 v{csr.version}</span>
				</div>
				<div class="grid grid-cols-[140px_1fr] gap-2">
					<span class="text-muted-foreground">Signature Alg:</span>
					<span class="font-mono text-xs">{csr.signature.algorithm}</span>
				</div>
			</div>
		</CollapsibleContent>
	</Collapsible>

	<!-- Public Key -->
	<Collapsible open={false}>
		<CollapsibleTrigger class="group flex w-full items-center gap-2 text-left">
			<ChevronRight
				class="h-4 w-4 transition-transform duration-200 group-data-[state=open]:rotate-90"
			/>
			<Key class="h-4 w-4" />
			<span class="font-medium">Public Key</span>
		</CollapsibleTrigger>
		<CollapsibleContent>
			<div class="mt-2 space-y-1 pl-6 text-sm">
				<div class="grid grid-cols-[140px_1fr] gap-2">
					<span class="text-muted-foreground">Algorithm:</span>
					<span class="font-mono text-xs">{csr.publicKey.algorithm}</span>
				</div>
				{#if csr.publicKey.keySize}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Key Size:</span>
						<span class="font-mono text-xs">{csr.publicKey.keySize} bits</span>
					</div>
				{/if}
				{#if csr.publicKey.curve}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Curve:</span>
						<span class="font-mono text-xs">{csr.publicKey.curve}</span>
					</div>
				{/if}
			</div>
		</CollapsibleContent>
	</Collapsible>

	<!-- Thumbprints -->
	<Collapsible open={false}>
		<CollapsibleTrigger class="group flex w-full items-center gap-2 text-left">
			<ChevronRight
				class="h-4 w-4 transition-transform duration-200 group-data-[state=open]:rotate-90"
			/>
			<FingerprintPattern class="h-4 w-4" />
			<span class="font-medium">Thumbprints</span>
		</CollapsibleTrigger>
		<CollapsibleContent>
			<div class="mt-2 space-y-1 pl-6 text-sm">
				<div class="grid grid-cols-[140px_1fr] gap-2">
					<span class="text-muted-foreground">SHA-1:</span>
					<span class="font-mono text-xs break-all">{csr.thumbprints.sha1}</span
					>
				</div>
				<div class="grid grid-cols-[140px_1fr] gap-2">
					<span class="text-muted-foreground">SHA-256:</span>
					<span class="font-mono text-xs break-all"
						>{csr.thumbprints.sha256}</span
					>
				</div>
			</div>
		</CollapsibleContent>
	</Collapsible>

	<!-- Attributes -->
	{#if csr.attributes.length > 0}
		<Collapsible open={false}>
			<CollapsibleTrigger
				class="group flex w-full items-center gap-2 text-left"
			>
				<ChevronRight
					class="h-4 w-4 transition-transform duration-200 group-data-[state=open]:rotate-90"
				/>
				<FileText class="h-4 w-4" />
				<span class="font-medium">Attributes</span>
				<Badge variant="secondary" class="text-xs"
					>{csr.attributes.length}</Badge
				>
			</CollapsibleTrigger>
			<CollapsibleContent>
				<div class="mt-2 space-y-3 pl-6">
					{#each csr.attributes as attr (attr.oid)}
						<div class="rounded-md border p-2 text-sm">
							<div class="flex items-center gap-2">
								<span class="font-medium">{attr.name}</span>
							</div>
							<div class="text-xs text-muted-foreground">{attr.oid}</div>
							{#each attr.values as value, i (i)}
								<pre
									class="mt-1 font-mono text-xs break-all whitespace-pre-wrap">{value}</pre>
							{/each}
						</div>
					{/each}
				</div>
			</CollapsibleContent>
		</Collapsible>
	{/if}

	<!-- Extensions -->
	{#if csr.extensions.length > 0}
		<Collapsible open={false}>
			<CollapsibleTrigger
				class="group flex w-full items-center gap-2 text-left"
			>
				<ChevronRight
					class="h-4 w-4 transition-transform duration-200 group-data-[state=open]:rotate-90"
				/>
				<Lock class="h-4 w-4" />
				<span class="font-medium">Requested Extensions</span>
				<Badge variant="secondary" class="text-xs"
					>{csr.extensions.length}</Badge
				>
			</CollapsibleTrigger>
			<CollapsibleContent>
				<div class="mt-2 space-y-3 pl-6">
					{#each csr.extensions as ext (ext.oid)}
						{@const renderedValue = renderExtensionValue(ext)}
						<div class="rounded-md border p-2 text-sm">
							<div class="flex items-center gap-2">
								<span class="font-medium">{ext.name}</span>
								{#if ext.critical}
									<Badge variant="destructive" class="text-xs">Critical</Badge>
								{/if}
							</div>
							<div class="text-xs text-muted-foreground">{ext.oid}</div>
							{#if renderedValue}
								<pre
									class="mt-1 font-mono text-xs break-all whitespace-pre-wrap">{renderedValue}</pre>
							{/if}
						</div>
					{/each}
				</div>
			</CollapsibleContent>
		</Collapsible>
	{/if}
</div>
