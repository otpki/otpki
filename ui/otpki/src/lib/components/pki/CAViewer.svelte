<script lang="ts">
	import {
		Building,
		Calendar,
		ChevronRight,
		CircleAlert,
		Download,
		FileText,
		Shield,
		X
	} from '@lucide/svelte';

	import CertificateChain from '#lib/components/pki/CertificateChain.svelte';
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
	import { Separator } from '#lib/components/shadcn/ui/separator';
	import { Skeleton } from '#lib/components/shadcn/ui/skeleton';
	import { pluginRegistry } from '#lib/plugins/compiled';
	import {
		parseCertificateDer,
		type ParsedCertificate
	} from '#lib/utils/certificate-parser';
	import {
		derToPem,
		formatDate,
		pemToDer,
		sanitizeFilename
	} from '#lib/utils/formatters';
	import {
		type CertificateAuthority,
		type CertificateAuthorityArtifact,
		CertificateAuthorityIssuer,
		CertificateAuthorityStatus,
		type LinkCertificate
	} from '#proto/otpki/common/core/certificate_authority/v1/certificate_authority_pb';

	interface Props {
		certificateAuthority?: CertificateAuthority | null;
		onCertificateSelection?: (cert: CertificateAuthorityArtifact) => void;
		onCASelection?: (caID: string) => void;
		onClose?: () => void;
	}

	let {
		certificateAuthority,
		onCertificateSelection,
		onCASelection,
		onClose
	}: Props = $props();

	const caData = $derived(certificateAuthority);

	function formatEnumName(value: unknown): string {
		const s = String(value ?? '');
		const last = s.split('_').pop() ?? s;
		return last
			.toLowerCase()
			.replace(/-/g, ' ')
			.replace(/\b\w/g, (c) => c.toUpperCase());
	}

	function getCADisplayName(ca?: CertificateAuthority | null): string {
		if (!ca) return 'Certificate Authority';
		return ca.name || `CA ${ca.id}`;
	}

	function providerLabel(providerId?: string): string {
		if (!providerId) return 'Unknown';
		return (
			pluginRegistry.certificateAuthorityProviders.labelFor(providerId) ||
			providerId
		);
	}

	function triggerDownload(
		content: Uint8Array | string,
		filename: string,
		type?: string
	) {
		const blob = new Blob([content as BlobPart], {
			type:
				type ||
				(typeof content === 'string'
					? 'application/x-pem-file'
					: 'application/octet-stream')
		});
		const url = URL.createObjectURL(blob);
		const a = document.createElement('a');
		a.href = url;
		a.download = filename;
		document.body.appendChild(a);
		a.click();
		document.body.removeChild(a);
		URL.revokeObjectURL(url);
	}

	function artifactExtension(artifact: CertificateAuthorityArtifact): string {
		const f = (artifact.format || '').toLowerCase();
		if (f.includes('pem')) return '.pem';
		if (f.includes('der')) return '.der';
		if (f.includes('ssh')) return '.pub';
		if (f.includes('cvc')) return '.cvc';
		return '.bin';
	}

	function artifactMime(artifact: CertificateAuthorityArtifact): string {
		const f = (artifact.format || '').toLowerCase();
		if (f.includes('pem')) return 'application/x-pem-file';
		return 'application/octet-stream';
	}

	function downloadArtifact(
		artifact: CertificateAuthorityArtifact,
		index: number,
		suffix = ''
	) {
		const name = sanitizeFilename(getCADisplayName(caData));
		const ext = artifactExtension(artifact);
		triggerDownload(
			artifact.data,
			`${name}_${suffix}_part${index + 1}${ext}`,
			artifactMime(artifact)
		);
	}

	function artifactAsDer(artifact: CertificateAuthorityArtifact): Uint8Array {
		if ((artifact.format || '').toLowerCase().includes('pem')) {
			return pemToDer(artifact.data);
		}
		return artifact.data;
	}

	function roleLabel(parsed: ParsedCertificate | null): string {
		if (!parsed) return 'Credential';
		if (!parsed.isCA) return 'End Entity';
		return parsed.isSelfSigned ? 'Root CA' : 'Intermediate CA';
	}

	async function parseArtifacts(artifacts: CertificateAuthorityArtifact[]) {
		return Promise.all(
			artifacts.map(async (artifact, index) => {
				const f = (artifact.format || '').toLowerCase();
				if (!f.includes('x509') && !f.includes('pkcs')) {
					return { artifact, parsed: null, error: null, index };
				}
				try {
					const der = artifactAsDer(artifact);
					const parsed = await parseCertificateDer(der);
					return { artifact, parsed, error: null, index };
				} catch (error) {
					return { artifact, parsed: null, error: error as Error, index };
				}
			})
		);
	}

	const parsedCurrentChain = $derived(
		caData?.certificateChain?.length
			? parseArtifacts(caData.certificateChain)
			: Promise.resolve([])
	);

	function toChainNodes(parsed: Awaited<ReturnType<typeof parseArtifacts>>) {
		return parsed.map(({ artifact, parsed: cert, index }) => ({
			cert,
			label: cert ? roleLabel(cert) : artifact.format,
			id: String(index),
			selectable: false
		}));
	}

	function linkCertArtifacts(
		link: LinkCertificate
	): CertificateAuthorityArtifact[] {
		return link.certificateChain ?? [];
	}
</script>

<div class="relative">
	{#if onClose}
		<div class="flex items-center justify-between border-b p-4">
			<h2 class="text-lg font-semibold">CA Information</h2>
			<Button variant="ghost" size="icon" onclick={onClose} class="h-8 w-8">
				<X class="h-4 w-4" />
			</Button>
		</div>
	{/if}

	<div class="pt-6 pb-6 pl-6">
		{#if certificateAuthority}
			<div class="mr-6 space-y-4">
				<!-- CA Details -->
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
								<div class="flex items-center gap-2">
									<Badge variant="secondary"
										>{formatEnumName(
											CertificateAuthorityStatus[certificateAuthority.status]
										)}</Badge
									>
									{#if !certificateAuthority.issuerCertificateAuthorityId}
										<Badge variant="default">Root CA</Badge>
									{:else}
										<Badge variant="secondary">Intermediate CA</Badge>
									{/if}
								</div>
							</div>
						</CollapsibleTrigger>
						<CollapsibleContent>
							<div class="my-4 space-y-4 p-4 pt-0">
								<div>
									<h3 class="text-lg font-semibold">
										{getCADisplayName(certificateAuthority)}
									</h3>
									<p class="text-sm text-muted-foreground">
										CA ID: {certificateAuthority.id}
									</p>
									{#if certificateAuthority.description}
										<p class="mt-1 text-sm text-muted-foreground">
											{certificateAuthority.description}
										</p>
									{/if}
								</div>

								<Separator />

								<div class="grid grid-cols-1 gap-4 text-sm md:grid-cols-2">
									<div class="space-y-3">
										<h4 class="flex items-center gap-2 font-medium">
											<Building class="h-4 w-4" />
											Basic Information
										</h4>
										<div class="space-y-2 pl-6">
											<div>
												<span class="text-muted-foreground">Provider:</span>
												<p class="font-mono text-xs">
													{providerLabel(certificateAuthority.providerId)}
												</p>
											</div>
											<div>
												<span class="text-muted-foreground">Issuer:</span>
												<p class="font-mono text-xs">
													{formatEnumName(
														CertificateAuthorityIssuer[
															certificateAuthority.issuer
														]
													)}
												</p>
											</div>
											{#if certificateAuthority.issuerCertificateAuthorityId}
												<div>
													<span class="text-muted-foreground"
														>Parent CA ID:</span
													>
													<p class="font-mono text-xs">
														{certificateAuthority.issuerCertificateAuthorityId}
													</p>
												</div>
											{/if}
											<div>
												<span class="text-muted-foreground"
													>Certificate Profile:</span
												>
												<p class="font-mono text-xs">
													{certificateAuthority.certificateProfileId}
												</p>
											</div>
											<div>
												<span class="text-muted-foreground">Key:</span>
												<p class="font-mono text-xs">
													{certificateAuthority.keyId || 'None'}
												</p>
											</div>
											{#if certificateAuthority.alternativeKeyId}
												<div>
													<span class="text-muted-foreground"
														>Alternative Key:</span
													>
													<p class="font-mono text-xs">
														{certificateAuthority.alternativeKeyId}
													</p>
												</div>
											{/if}
										</div>
									</div>

									{#if certificateAuthority.rolloverKeyId}
										<div class="space-y-3">
											<h4 class="flex items-center gap-2 font-medium">
												<FileText class="h-4 w-4" />
												Rollover
											</h4>
											<div class="space-y-2 pl-6">
												<div>
													<span class="text-muted-foreground"
														>Rollover Key:</span
													>
													<p class="font-mono text-xs">
														{certificateAuthority.rolloverKeyId}
													</p>
												</div>
												{#if certificateAuthority.rolloverAlternativeKeyId}
													<div>
														<span class="text-muted-foreground"
															>Rollover Alt Key:</span
														>
														<p class="font-mono text-xs">
															{certificateAuthority.rolloverAlternativeKeyId}
														</p>
													</div>
												{/if}
											</div>
										</div>
									{/if}

									<div class="space-y-3">
										<h4 class="flex items-center gap-2 font-medium">
											<Calendar class="h-4 w-4" />
											Timestamps
										</h4>
										<div class="space-y-2 pl-6">
											<div>
												<span class="text-muted-foreground">Created:</span>
												<p class="font-mono text-xs">
													{formatDate(certificateAuthority.createdAt)}
												</p>
											</div>
											<div>
												<span class="text-muted-foreground">Updated:</span>
												<p class="font-mono text-xs">
													{formatDate(certificateAuthority.updatedAt)}
												</p>
											</div>
											{#if certificateAuthority.revokedAt}
												<div>
													<span class="text-muted-foreground">Revoked:</span>
													<p class="font-mono text-xs">
														{formatDate(certificateAuthority.revokedAt)}
													</p>
												</div>
											{/if}
										</div>
									</div>
								</div>

								{#if certificateAuthority.issuerCertificateAuthorityId}
									<Separator />
									<div class="space-y-3">
										<Button
											variant="outline"
											size="sm"
											onclick={() =>
												onCASelection?.(
													certificateAuthority.issuerCertificateAuthorityId!
												)}
										>
											<Shield class="mr-1 h-4 w-4" />
											View Parent CA
										</Button>
									</div>
								{/if}
							</div>
						</CollapsibleContent>
					</Card>
				</Collapsible>

				<!-- Active Certificate Chain -->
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
									<h3 class="text-sm font-medium">Active Certificate Chain</h3>
								</div>
								<Badge variant="secondary" class="text-xs">
									{caData?.certificateChain?.length ?? 0}
								</Badge>
							</div>
						</CollapsibleTrigger>
						<CollapsibleContent>
							<div class="w-full p-4 pt-0">
								{#if caData?.certificateChain && caData.certificateChain.length > 0}
									<div class="mb-3 flex items-center justify-end">
										<Button
											variant="outline"
											size="sm"
											onclick={() => {
												const pemParts = caData.certificateChain.map((a) => {
													if ((a.format || '').toLowerCase().includes('pem')) {
														return new TextDecoder().decode(a.data);
													}
													return derToPem(a.data, 'CERTIFICATE');
												});
												triggerDownload(
													pemParts.join('\n'),
													`${sanitizeFilename(getCADisplayName(caData))}_chain.pem`
												);
											}}
										>
											<Download class="mr-2 h-4 w-4" />
											Download Chain (PEM)
										</Button>
									</div>
									{#await parsedCurrentChain}
										<div class="space-y-2">
											<Skeleton class="h-12 w-full" />
											<Skeleton class="h-12 w-full" />
										</div>
									{:then parsed}
										<ScrollArea class="h-70 w-full">
											{#if parsed.some((p) => p.parsed)}
												<CertificateChain
													nodes={toChainNodes(parsed)}
													connected={false}
													onSelect={(_node, index) => {
														const artifact = caData?.certificateChain?.[index];
														if (artifact) onCertificateSelection?.(artifact);
													}}
												>
													{#snippet actions(_node, index)}
														{@const entry = parsed[index]}
														{#if entry}
															<Button
																variant="ghost"
																size="icon"
																class="h-8 w-8 text-muted-foreground hover:text-foreground"
																onclick={(e: MouseEvent) => {
																	e.stopPropagation();
																	downloadArtifact(
																		entry.artifact,
																		index,
																		'active'
																	);
																}}
															>
																<Download class="h-4 w-4" />
															</Button>
														{/if}
													{/snippet}
												</CertificateChain>
											{:else}
												<div class="space-y-2">
													{#each caData?.certificateChain ?? [] as artifact, index (index)}
														<div
															class="flex items-center justify-between rounded border p-3"
														>
															<div class="min-w-0">
																<p class="text-sm font-medium">
																	Artifact {index + 1}
																</p>
																<p class="text-xs text-muted-foreground">
																	Format: {artifact.format}
																</p>
															</div>
															<Button
																variant="ghost"
																size="icon"
																class="h-8 w-8"
																onclick={() =>
																	downloadArtifact(artifact, index, 'active')}
															>
																<Download class="h-4 w-4" />
															</Button>
														</div>
													{/each}
												</div>
											{/if}
										</ScrollArea>
									{:catch error}
										<Alert variant="destructive">
											<CircleAlert class="h-4 w-4" />
											<p>Error processing certificates</p>
											<p class="mt-1 text-sm text-muted-foreground">
												{error.message}
											</p>
										</Alert>
									{/await}
								{:else}
									<Alert>
										<CircleAlert class="h-4 w-4" />
										<p>
											This certificate authority has no active certificate chain
											yet.
										</p>
									</Alert>
								{/if}
							</div>
						</CollapsibleContent>
					</Card>
				</Collapsible>

				<!-- Renewed Certificates -->
				{#if caData?.renewedCertificates && caData.renewedCertificates.length > 0}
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
										<h3 class="text-sm font-medium">Renewed Certificates</h3>
									</div>
									<Badge variant="secondary" class="text-xs">
										{caData.renewedCertificates.length}
									</Badge>
								</div>
							</CollapsibleTrigger>
							<CollapsibleContent>
								<div class="w-full p-4 pt-0">
									<ScrollArea class="h-70 w-full">
										<div class="space-y-2">
											{#each caData.renewedCertificates as artifact, index (index)}
												<div
													class="flex items-center justify-between rounded border p-3"
												>
													<div class="min-w-0">
														<p class="text-sm font-medium">
															Renewed {index + 1}
														</p>
														<p class="text-xs text-muted-foreground">
															Format: {artifact.format}
														</p>
													</div>
													<Button
														variant="ghost"
														size="icon"
														class="h-8 w-8"
														onclick={() =>
															downloadArtifact(artifact, index, 'renewed')}
													>
														<Download class="h-4 w-4" />
													</Button>
												</div>
											{/each}
										</div>
									</ScrollArea>
								</div>
							</CollapsibleContent>
						</Card>
					</Collapsible>
				{/if}

				<!-- Rollover Chain -->
				{#if caData?.rolloverCertificateChain && caData.rolloverCertificateChain.length > 0}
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
										<h3 class="text-sm font-medium">Rollover Chain</h3>
									</div>
									<Badge variant="secondary" class="text-xs">
										{caData.rolloverCertificateChain.length}
									</Badge>
								</div>
							</CollapsibleTrigger>
							<CollapsibleContent>
								<div class="w-full p-4 pt-0">
									<ScrollArea class="h-70 w-full">
										<div class="space-y-2">
											{#each caData.rolloverCertificateChain as artifact, index (index)}
												<div
													class="flex items-center justify-between rounded border p-3"
												>
													<div class="min-w-0">
														<p class="text-sm font-medium">
															Rollover {index + 1}
														</p>
														<p class="text-xs text-muted-foreground">
															Format: {artifact.format}
														</p>
													</div>
													<Button
														variant="ghost"
														size="icon"
														class="h-8 w-8"
														onclick={() =>
															downloadArtifact(artifact, index, 'rollover')}
													>
														<Download class="h-4 w-4" />
													</Button>
												</div>
											{/each}
										</div>
									</ScrollArea>
								</div>
							</CollapsibleContent>
						</Card>
					</Collapsible>
				{/if}

				<!-- Link Certificates -->
				{#if caData?.linkCertificates && caData.linkCertificates.length > 0}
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
										<h3 class="text-sm font-medium">Link Certificates</h3>
									</div>
									<Badge variant="secondary" class="text-xs">
										{caData.linkCertificates.length}
									</Badge>
								</div>
							</CollapsibleTrigger>
							<CollapsibleContent>
								<div class="w-full p-4 pt-0">
									<ScrollArea class="h-70 w-full">
										<div class="space-y-2">
											{#each caData.linkCertificates as link, linkIndex (linkIndex)}
												<div class="rounded border p-3">
													<p class="text-sm font-medium">
														Link {linkIndex + 1} — Generation {link.generation}
													</p>
													{#if link.keyId}
														<p class="text-xs text-muted-foreground">
															Key: {link.keyId}
														</p>
													{/if}
													<div class="mt-2 space-y-2">
														{#each linkCertArtifacts(link) as artifact, artifactIndex (artifactIndex)}
															<div
																class="flex items-center justify-between rounded bg-muted p-2"
															>
																<div>
																	<p class="text-xs font-medium">
																		Artifact {artifactIndex + 1}
																	</p>
																	<p class="text-xs text-muted-foreground">
																		Format: {artifact.format}
																	</p>
																</div>
																<Button
																	variant="ghost"
																	size="icon"
																	class="h-7 w-7"
																	onclick={() =>
																		downloadArtifact(
																			artifact,
																			artifactIndex,
																			`link${linkIndex + 1}`
																		)}
																>
																	<Download class="h-4 w-4" />
																</Button>
															</div>
														{/each}
													</div>
												</div>
											{/each}
										</div>
									</ScrollArea>
								</div>
							</CollapsibleContent>
						</Card>
					</Collapsible>
				{/if}
			</div>
		{/if}
	</div>
</div>
