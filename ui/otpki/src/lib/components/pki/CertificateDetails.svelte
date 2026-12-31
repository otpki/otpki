<script lang="ts">
	import {
		Building,
		Calendar,
		ChevronRight,
		CircleAlert,
		CircleCheck,
		CircleX,
		Clock,
		FingerprintIcon,
		Hash,
		Key,
		Lock,
		Shield
	} from '@lucide/svelte';

	import { Badge } from '#lib/components/shadcn/ui/badge';
	import {
		Collapsible,
		CollapsibleContent,
		CollapsibleTrigger
	} from '#lib/components/shadcn/ui/collapsible';
	import { Separator } from '#lib/components/shadcn/ui/separator';
	import type {
		ParsedCertificate,
		ParsedExtension,
		ParsedName
	} from '#lib/utils/certificate-parser';

	interface Props {
		parsedCert: ParsedCertificate;
	}

	let { parsedCert }: Props = $props();

	// For decidiing whether or not to render subject/issuer in sidebar
	function hasNameDetails(name: ParsedName): boolean {
		return Boolean(
			name.commonName ||
			name.organization?.length ||
			name.organizationalUnit?.length ||
			name.country?.length ||
			name.state?.length ||
			name.locality?.length ||
			name.serialNumber ||
			name.emailAddress
		);
	}

	const hasSubjectDetails = $derived(hasNameDetails(parsedCert.subject));
	const hasIssuerDetails = $derived(hasNameDetails(parsedCert.issuer));

	function formatDate(date: Date): string {
		return date.toLocaleDateString('en-US', {
			year: 'numeric',
			month: 'short',
			day: 'numeric',
			hour: '2-digit',
			minute: '2-digit'
		});
	}

	function getValidityStatus(): {
		label: string;
		variant: 'default' | 'destructive' | 'secondary' | 'outline';
		icon: typeof CircleCheck;
	} {
		// Check expiration status
		if (parsedCert.validity.isExpired) {
			return { label: 'Expired', variant: 'destructive', icon: CircleX };
		}
		if (parsedCert.validity.isNotYetValid) {
			return { label: 'Not Yet Valid', variant: 'secondary', icon: Clock };
		}
		if (parsedCert.validity.daysRemaining <= 30) {
			return { label: 'Expiring Soon', variant: 'outline', icon: CircleAlert };
		}
		return { label: 'Valid', variant: 'default', icon: CircleCheck };
	}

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

			// AIA entries
			if (value[0] && typeof value[0] === 'object' && 'method' in value[0]) {
				return value
					.map(
						(v: { method: string; location: string }) =>
							`${v.method}: ${v.location}`
					)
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

			// Authority Key Identifier
			if ('keyIdentifier' in value) {
				const aki = value as {
					keyIdentifier?: string;
					authorityCertSerialNumber?: string;
				};
				const parts: string[] = [];
				if (aki.keyIdentifier) {
					parts.push(`Key ID: ${aki.keyIdentifier}`);
				}
				if (aki.authorityCertSerialNumber) {
					parts.push(`Serial: ${aki.authorityCertSerialNumber}`);
				}
				return parts.join('\n') || undefined;
			}
		}

		return undefined;
	}

	const validityStatus = $derived(getValidityStatus());
</script>

<div class="space-y-4">
	<!-- Header with badges -->
	<div class="flex flex-wrap items-center gap-2">
		{#if parsedCert.isCA}
			<Badge variant="default">CA Certificate</Badge>
		{:else}
			<Badge variant="outline">End Entity</Badge>
		{/if}
		{#if parsedCert.isSelfSigned}
			<Badge variant="secondary">Self-Signed</Badge>
		{/if}
		<Badge variant={validityStatus.variant}>
			<validityStatus.icon class="mr-1 h-3 w-3" />
			{validityStatus.label}
		</Badge>
	</div>

	<!-- Basic Info -->
	<div>
		<h3 class="text-lg font-semibold">
			{parsedCert.subject.commonName || 'Unknown'}
		</h3>
	</div>

	<Separator />

	<!-- Subject -->
	<Collapsible open={hasSubjectDetails} disabled={!hasSubjectDetails}>
		<CollapsibleTrigger class="group flex w-full items-center gap-2 text-left">
			<ChevronRight
				class="h-4 w-4 transition-transform duration-200 group-data-[state=open]:rotate-90 {hasSubjectDetails
					? ''
					: 'invisible'}"
			/>
			<Building class="h-4 w-4" />
			<span class="font-medium">Subject</span>
			{#if !hasSubjectDetails}
				<span class="text-xs text-muted-foreground italic">(empty)</span>
			{/if}
		</CollapsibleTrigger>
		<CollapsibleContent>
			<div class="mt-2 space-y-1 pl-6 text-sm">
				{#if parsedCert.subject.commonName}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Common Name:</span>
						<span class="font-mono text-xs break-all"
							>{parsedCert.subject.commonName}</span
						>
					</div>
				{/if}
				{#if parsedCert.subject.organization?.length}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Organization:</span>
						<span class="font-mono text-xs break-all"
							>{parsedCert.subject.organization.join(', ')}</span
						>
					</div>
				{/if}
				{#if parsedCert.subject.organizationalUnit?.length}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Org. Unit:</span>
						<span class="font-mono text-xs break-all"
							>{parsedCert.subject.organizationalUnit.join(', ')}</span
						>
					</div>
				{/if}
				{#if parsedCert.subject.country?.length}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Country:</span>
						<span class="font-mono text-xs"
							>{parsedCert.subject.country.join(', ')}</span
						>
					</div>
				{/if}
				{#if parsedCert.subject.state?.length}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">State/Province:</span>
						<span class="font-mono text-xs"
							>{parsedCert.subject.state.join(', ')}</span
						>
					</div>
				{/if}
				{#if parsedCert.subject.locality?.length}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Locality:</span>
						<span class="font-mono text-xs"
							>{parsedCert.subject.locality.join(', ')}</span
						>
					</div>
				{/if}
				{#if parsedCert.subject.serialNumber}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Serial Number:</span>
						<span class="font-mono text-xs break-all"
							>{parsedCert.subject.serialNumber}</span
						>
					</div>
				{/if}
				{#if parsedCert.subject.emailAddress}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Email:</span>
						<span class="font-mono text-xs"
							>{parsedCert.subject.emailAddress}</span
						>
					</div>
				{/if}
			</div>
		</CollapsibleContent>
	</Collapsible>

	<!-- Issuer -->
	<Collapsible
		open={!parsedCert.isSelfSigned && hasIssuerDetails}
		disabled={!hasIssuerDetails}
	>
		<CollapsibleTrigger class="group flex w-full items-center gap-2 text-left">
			<ChevronRight
				class="h-4 w-4 transition-transform duration-200 group-data-[state=open]:rotate-90 {hasIssuerDetails
					? ''
					: 'invisible'}"
			/>
			<Shield class="h-4 w-4" />
			<span class="font-medium">Issuer</span>
			{#if parsedCert.isSelfSigned}
				<span class="text-xs text-muted-foreground italic">(Self-signed)</span>
			{/if}
			{#if !hasIssuerDetails}
				<span class="text-xs text-muted-foreground italic">(empty)</span>
			{/if}
		</CollapsibleTrigger>
		<CollapsibleContent>
			<div class="mt-2 space-y-1 pl-6 text-sm">
				{#if parsedCert.issuer.commonName}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Common Name:</span>
						<span class="font-mono text-xs break-all"
							>{parsedCert.issuer.commonName}</span
						>
					</div>
				{/if}
				{#if parsedCert.issuer.organization?.length}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Organization:</span>
						<span class="font-mono text-xs break-all"
							>{parsedCert.issuer.organization.join(', ')}</span
						>
					</div>
				{/if}
				{#if parsedCert.issuer.organizationalUnit?.length}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Org. Unit:</span>
						<span class="font-mono text-xs break-all"
							>{parsedCert.issuer.organizationalUnit.join(', ')}</span
						>
					</div>
				{/if}
				{#if parsedCert.issuer.country?.length}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Country:</span>
						<span class="font-mono text-xs"
							>{parsedCert.issuer.country.join(', ')}</span
						>
					</div>
				{/if}
				{#if parsedCert.issuer.state?.length}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">State/Province:</span>
						<span class="font-mono text-xs"
							>{parsedCert.issuer.state.join(', ')}</span
						>
					</div>
				{/if}
				{#if parsedCert.issuer.locality?.length}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Locality:</span>
						<span class="font-mono text-xs"
							>{parsedCert.issuer.locality.join(', ')}</span
						>
					</div>
				{/if}
				{#if parsedCert.issuer.serialNumber}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Serial Number:</span>
						<span class="font-mono text-xs break-all"
							>{parsedCert.issuer.serialNumber}</span
						>
					</div>
				{/if}
				{#if parsedCert.issuer.emailAddress}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Email:</span>
						<span class="font-mono text-xs"
							>{parsedCert.issuer.emailAddress}</span
						>
					</div>
				{/if}
			</div>
		</CollapsibleContent>
	</Collapsible>

	<!-- Validity -->
	<Collapsible open={true}>
		<CollapsibleTrigger class="group flex w-full items-center gap-2 text-left">
			<ChevronRight
				class="h-4 w-4 transition-transform duration-200 group-data-[state=open]:rotate-90"
			/>
			<Calendar class="h-4 w-4" />
			<span class="font-medium">Validity Period</span>
		</CollapsibleTrigger>
		<CollapsibleContent>
			<div class="mt-2 space-y-1 pl-6 text-sm">
				<div class="grid grid-cols-[140px_1fr] gap-2">
					<span class="text-muted-foreground">Not Before:</span>
					<span class="font-mono text-xs"
						>{formatDate(parsedCert.validity.notBefore)}</span
					>
				</div>
				<div class="grid grid-cols-[140px_1fr] gap-2">
					<span class="text-muted-foreground">Not After:</span>
					<span class="font-mono text-xs"
						>{formatDate(parsedCert.validity.notAfter)}</span
					>
				</div>
				<div class="grid grid-cols-[140px_1fr] gap-2">
					<span class="text-muted-foreground">Days Remaining:</span>
					<span
						class="font-mono text-xs"
						class:text-destructive={parsedCert.validity.daysRemaining <= 0}
						class:text-yellow-600={parsedCert.validity.daysRemaining > 0 &&
							parsedCert.validity.daysRemaining <= 30}
					>
						{parsedCert.validity.daysRemaining}
					</span>
				</div>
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
					<span class="font-mono text-xs">X.509 v{parsedCert.version}</span>
				</div>
				<div class="grid grid-cols-[140px_1fr] gap-2">
					<span class="text-muted-foreground">Serial Number:</span>
					<span class="font-mono text-xs break-all"
						>{parsedCert.serialNumber}</span
					>
				</div>
				<div class="grid grid-cols-[140px_1fr] gap-2">
					<span class="text-muted-foreground">Signature Alg:</span>
					<span class="font-mono text-xs">{parsedCert.signature.algorithm}</span
					>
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
					<span class="font-mono text-xs">{parsedCert.publicKey.algorithm}</span
					>
				</div>
				{#if parsedCert.publicKey.keySize}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Key Size:</span>
						<span class="font-mono text-xs"
							>{parsedCert.publicKey.keySize} bits</span
						>
					</div>
				{/if}
				{#if parsedCert.publicKey.curve}
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Curve:</span>
						<span class="font-mono text-xs">{parsedCert.publicKey.curve}</span>
					</div>
				{/if}
			</div>
		</CollapsibleContent>
	</Collapsible>

	<!-- Thumbprints - NOTE: Only visible when ski wasn't included in ext -->
	{#if parsedCert.thumbprints}
		<Collapsible open={false}>
			<CollapsibleTrigger
				class="group flex w-full items-center gap-2 text-left"
			>
				<ChevronRight
					class="h-4 w-4 transition-transform duration-200 group-data-[state=open]:rotate-90"
				/>
				<FingerprintIcon class="h-4 w-4" />
				<span class="font-medium">Thumbprint</span>
			</CollapsibleTrigger>
			<CollapsibleContent>
				<div class="mt-2 space-y-1 pl-6 text-sm">
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">SHA-256:</span>
						<span class="font-mono text-xs break-all"
							>{parsedCert.thumbprints.sha256}</span
						>
					</div>
				</div>
			</CollapsibleContent>
		</Collapsible>
	{/if}

	<!-- Extensions -->
	{#if parsedCert.extensions.length > 0}
		<Collapsible open={false}>
			<CollapsibleTrigger
				class="group flex w-full items-center gap-2 text-left"
			>
				<ChevronRight
					class="h-4 w-4 transition-transform duration-200 group-data-[state=open]:rotate-90"
				/>
				<Lock class="h-4 w-4" />
				<span class="font-medium">Extensions</span>
				<Badge variant="secondary" class="text-xs"
					>{parsedCert.extensions.length}</Badge
				>
			</CollapsibleTrigger>
			<CollapsibleContent>
				<div class="mt-2 space-y-3 pl-6">
					{#each parsedCert.extensions as ext (ext.oid)}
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
