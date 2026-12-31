<script lang="ts">
	import { ChevronRight, CircleAlert, X } from '@lucide/svelte';
	import { tick } from 'svelte';

	import CertificateChain from '#lib/components/pki/CertificateChain.svelte';
	import CertificateDetails from '#lib/components/pki/CertificateDetails.svelte';
	import { Alert } from '#lib/components/shadcn/ui/alert';
	import { Badge } from '#lib/components/shadcn/ui/badge';
	import { Button } from '#lib/components/shadcn/ui/button';
	import { Card } from '#lib/components/shadcn/ui/card';
	import {
		Collapsible,
		CollapsibleContent,
		CollapsibleTrigger
	} from '#lib/components/shadcn/ui/collapsible';
	import { ScrollArea } from '#lib/components/shadcn/ui/scroll-area';
	import { Skeleton } from '#lib/components/shadcn/ui/skeleton';
	import {
		parseCertificateDer,
		type ParsedCertificate
	} from '#lib/utils/certificate-parser';
	import type { Certificate } from '#proto/otpki/common/core/certificate/v1/certificate_pb';
	import type { CertificateAuthorityArtifact } from '#proto/otpki/common/core/certificate_authority/v1/certificate_authority_pb';

	interface Props {
		certificate?: Certificate | null;
		onClose?: () => void;
	}

	let { certificate, onClose }: Props = $props();

	interface ChainNode {
		cert: ParsedCertificate;
		isThisCert: boolean;
		label: string;
		id?: string;
	}

	let loading = $state(true);
	let error = $state<string | null>(null);
	let leafCert = $state<ParsedCertificate | null>(null);
	let chainNodes = $state<ChainNode[]>([]);

	let certJob = 0;

	$effect(() => {
		const job = ++certJob;

		const chain = certificate?.certificateChain ?? [];
		const certBytes = chain[0]?.data;
		const chainArtifacts = chain.slice(1);
		const leafHasIssuer = chain.length > 1;
		const leafId = certificate?.id;

		loading = true;
		error = null;

		void (async () => {
			await tick();
			try {
				const [leaf, parents] = await Promise.all([
					certBytes && certBytes.length ? parseCertificateDer(certBytes) : null,
					parseChain(chainArtifacts)
				]);
				if (job !== certJob) return;

				if (leaf) leaf.isSelfSigned = !leafHasIssuer;

				const ordered = leaf
					? [...parents].reverse().concat(leaf)
					: [...parents].reverse();

				leafCert = leaf;
				chainNodes = ordered.map((cert, index) => {
					const isThisCert = !!leaf && cert.serialNumber === leaf.serialNumber;
					return {
						cert,
						isThisCert,
						id: isThisCert ? leafId : undefined,
						label: roleLabel(cert, index === 0, isThisCert, leafHasIssuer)
					};
				});
				loading = false;
			} catch (err) {
				if (job !== certJob) {
					return;
				}
				error =
					err instanceof Error ? err.message : 'Failed to parse certificate';
				loading = false;
			}
		})();
	});

	async function parseChain(
		artifacts: CertificateAuthorityArtifact[]
	): Promise<ParsedCertificate[]> {
		const parsed = await Promise.all(
			artifacts
				.filter((artifact) => artifact.data?.length)
				.map((artifact) =>
					parseCertificateDer(artifact.data).catch((err) => {
						console.warn('Failed to parse chain certificate:', err);
						return null;
					})
				)
		);
		return parsed.filter((cert): cert is ParsedCertificate => cert !== null);
	}

	function roleLabel(
		cert: ParsedCertificate,
		isTop: boolean,
		isThisCert: boolean,
		leafHasIssuer: boolean
	): string {
		if (!cert.isCA) {
			return 'End Entity';
		}
		if (isThisCert) {
			return leafHasIssuer ? 'Intermediate CA' : 'Root CA';
		}
		return isTop ? 'Root CA' : 'Intermediate CA';
	}
</script>

<div class="relative">
	{#if onClose}
		<div class="flex items-center justify-between border-b p-4">
			<h2 class="text-lg font-semibold">Certificate Info</h2>
			<Button variant="ghost" size="icon" onclick={onClose} class="h-8 w-8">
				<X class="h-4 w-4" />
			</Button>
		</div>
	{/if}

	<div class="pt-6 pb-6 pl-6">
		{#if loading}
			<div class="space-y-4">
				<Skeleton class="h-8 w-48" />
				<Skeleton class="h-64 w-full" />
			</div>
		{:else if error}
			<Alert variant="destructive">
				<CircleAlert class="h-4 w-4" />
				<p>Error loading certificate hierarchy</p>
				<p class="mt-1 text-sm text-muted-foreground">{error}</p>
			</Alert>
		{:else}
			<div class="mr-6 space-y-4">
				<!-- Certificate Details -->
				<Collapsible open={true}>
					<Card class="py-0">
						<CollapsibleTrigger class="w-full">
							<div
								class="flex items-center justify-between p-4 transition-colors hover:bg-muted/50"
							>
								<div class="flex items-center gap-2">
									<ChevronRight
										class="h-4 w-4 transition-transform duration-200 in-data-[state=open]:rotate-90"
									/>
									<h3 class="text-sm font-medium">Details</h3>
								</div>
								{#if leafCert}
									<Badge variant={leafCert.isCA ? 'default' : 'outline'}>
										{leafCert.isCA ? 'CA Certificate' : 'End Entity'}
									</Badge>
								{/if}
							</div>
						</CollapsibleTrigger>
						<CollapsibleContent>
							<div class="p-4 pt-0">
								{#if leafCert}
									<CertificateDetails parsedCert={leafCert} />
								{:else}
									<p class="text-sm text-muted-foreground">
										No certificate data available
									</p>
								{/if}
							</div>
						</CollapsibleContent>
					</Card>
				</Collapsible>

				<!-- Certificate Chain -->
				<Collapsible open={false}>
					<Card class="py-0">
						<CollapsibleTrigger class="w-full">
							<div
								class="flex items-center justify-between p-4 transition-colors hover:bg-muted/50"
							>
								<div class="flex items-center gap-2">
									<ChevronRight
										class="h-4 w-4 transition-transform duration-200 in-data-[state=open]:rotate-90"
									/>
									<h3 class="text-sm font-medium">Certificate Chain</h3>
								</div>
								<Badge variant="secondary" class="text-xs">
									{chainNodes.length} Total
								</Badge>
							</div>
						</CollapsibleTrigger>
						<CollapsibleContent>
							<div class="p-4 pt-0">
								<ScrollArea>
									{#if chainNodes.length > 0}
										<CertificateChain nodes={chainNodes} />
									{:else}
										<Alert>No certificate data available</Alert>
									{/if}
								</ScrollArea>
							</div>
						</CollapsibleContent>
					</Card>
				</Collapsible>
			</div>
		{/if}
	</div>
</div>
