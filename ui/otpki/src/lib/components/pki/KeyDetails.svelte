<script lang="ts">
	import {
		Building,
		ChevronRight,
		FingerprintPattern,
		Key as KeyIcon,
		MapPin
	} from '@lucide/svelte';

	import { Badge } from '#lib/components/shadcn/ui/badge';
	import {
		Collapsible,
		CollapsibleContent,
		CollapsibleTrigger
	} from '#lib/components/shadcn/ui/collapsible';
	import { Separator } from '#lib/components/shadcn/ui/separator';
	import { pluginRegistry } from '#lib/plugins/compiled';
	import type { ParsedKey } from '#lib/utils/key-parser';
	import type { Key } from '#proto/otpki/common/core/key/v1/key_pb';
	import { KeyType } from '#proto/otpki/common/core/key/v1/key_pb';

	interface Props {
		key: Key;
		parsedKey?: ParsedKey | null;
		pqTypes?: number[];
	}

	let { key, parsedKey, pqTypes = [] }: Props = $props();

	// ENUM PARSERS - TODO: Will replace with locales

	function getKeyTypeName(keyType: KeyType): string {
		const name = KeyType[keyType];
		if (!name) return 'Unknown';
		// Remove KEY_TYPE_ prefix and format nicely
		return name.replace('KEY_TYPE_', '').replace(/_/g, ' ');
	}

	function getKeyLocationName(location: string): string {
		return (
			pluginRegistry.keyDrivers.get(location)?.label ?? (location || 'Unknown')
		);
	}

	function getKeyAlgorithmFamily(keyType: KeyType): string {
		const name = KeyType[keyType] || '';
		if (name.includes('RSA')) return 'RSA';
		if (name.includes('ECDSA') || name.includes('EC_')) return 'ECDSA';
		if (name.includes('ED25519') || name.includes('ED448')) return 'EdDSA';
		if (name.includes('DILITHIUM')) return 'Dilithium';
		if (name.includes('MLDSA')) return 'ML-DSA';
		if (name.includes('SLHDSA')) return 'SLH-DSA';
		return 'Unknown';
	}

	const isPQKey = $derived(pqTypes.includes(key.keyType));
	const algorithmFamily = $derived(getKeyAlgorithmFamily(key.keyType));
</script>

<div class="space-y-4">
	<!-- Header with badges -->
	<div class="flex flex-wrap items-center gap-2">
		<Badge variant="outline">{algorithmFamily}</Badge>
		{#if isPQKey}
			<Badge variant="secondary">Post-Quantum</Badge>
		{/if}
	</div>

	<!-- Basic Info -->
	<div>
		<h3 class="text-lg font-semibold">
			{key.name || 'Unnamed Key'}
		</h3>
		<p class="text-sm text-muted-foreground">
			Key ID: {key.id}
		</p>
		{#if key.description}
			<p class="mt-1 text-sm text-muted-foreground">
				{key.description}
			</p>
		{/if}
	</div>

	<Separator />

	<!-- Key Info -->
	<Collapsible open={true}>
		<CollapsibleTrigger class="group flex w-full items-center gap-2 text-left">
			<ChevronRight
				class="h-4 w-4 transition-transform duration-200 group-data-[state=open]:rotate-90"
			/>
			<Building class="h-4 w-4" />
			<span class="font-medium">Key Information</span>
		</CollapsibleTrigger>
		<CollapsibleContent>
			<div class="mt-2 space-y-1 pl-6 text-sm">
				<div class="grid grid-cols-[140px_1fr] gap-2">
					<span class="text-muted-foreground">Name:</span>
					<span class="font-mono text-xs break-all">{key.name}</span>
				</div>
				<div class="grid grid-cols-[140px_1fr] gap-2">
					<span class="text-muted-foreground">Key Type:</span>
					<span class="font-mono text-xs">{getKeyTypeName(key.keyType)}</span>
				</div>
			</div>
		</CollapsibleContent>
	</Collapsible>

	<!-- Storage Location -->
	<Collapsible open={true}>
		<CollapsibleTrigger class="group flex w-full items-center gap-2 text-left">
			<ChevronRight
				class="h-4 w-4 transition-transform duration-200 group-data-[state=open]:rotate-90"
			/>
			<MapPin class="h-4 w-4" />
			<span class="font-medium">Storage</span>
		</CollapsibleTrigger>
		<CollapsibleContent>
			<div class="mt-2 space-y-1 pl-6 text-sm">
				<div class="grid grid-cols-[140px_1fr] gap-2">
					<span class="text-muted-foreground">Key Location:</span>
					<span class="font-mono text-xs"
						>{getKeyLocationName(key.keyDriverType)}</span
					>
				</div>
				<div class="grid grid-cols-[140px_1fr] gap-2">
					<span class="text-muted-foreground">Key Storage Config:</span>
					<span class="font-mono text-xs">{key.keyStorageConfigId}</span>
				</div>
			</div>
		</CollapsibleContent>
	</Collapsible>

	<!-- Public Key Details (if parsed) -->
	{#if parsedKey}
		<Collapsible open={false}>
			<CollapsibleTrigger
				class="group flex w-full items-center gap-2 text-left"
			>
				<ChevronRight
					class="h-4 w-4 transition-transform duration-200 group-data-[state=open]:rotate-90"
				/>
				<KeyIcon class="h-4 w-4" />
				<span class="font-medium">Public Key Details</span>
			</CollapsibleTrigger>
			<CollapsibleContent>
				<div class="mt-2 space-y-1 pl-6 text-sm">
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">Algorithm:</span>
						<span class="font-mono text-xs"
							>{parsedKey.publicKey.algorithm}</span
						>
					</div>
					{#if parsedKey.publicKey.keySize}
						<div class="grid grid-cols-[140px_1fr] gap-2">
							<span class="text-muted-foreground">Key Size:</span>
							<span class="font-mono text-xs"
								>{parsedKey.publicKey.keySize} bits</span
							>
						</div>
					{/if}
					{#if parsedKey.publicKey.curve}
						<div class="grid grid-cols-[140px_1fr] gap-2">
							<span class="text-muted-foreground">Curve:</span>
							<span class="font-mono text-xs">{parsedKey.publicKey.curve}</span>
						</div>
					{/if}
				</div>
			</CollapsibleContent>
		</Collapsible>

		<!-- Thumbprints -->
		<Collapsible open={false}>
			<CollapsibleTrigger
				class="group flex w-full items-center gap-2 text-left"
			>
				<ChevronRight
					class="h-4 w-4 transition-transform duration-200 group-data-[state=open]:rotate-90"
				/>
				<FingerprintPattern class="h-4 w-4" />
				<span class="font-medium">Public Key Thumbprints</span>
			</CollapsibleTrigger>
			<CollapsibleContent>
				<div class="mt-2 space-y-1 pl-6 text-sm">
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">SHA-1:</span>
						<span class="font-mono text-xs break-all"
							>{parsedKey.thumbprints.sha1}</span
						>
					</div>
					<div class="grid grid-cols-[140px_1fr] gap-2">
						<span class="text-muted-foreground">SHA-256:</span>
						<span class="font-mono text-xs break-all"
							>{parsedKey.thumbprints.sha256}</span
						>
					</div>
				</div>
			</CollapsibleContent>
		</Collapsible>
	{/if}
</div>
