<script lang="ts">
	import { toJson } from '@bufbuild/protobuf';
	import { type Any, anyUnpack } from '@bufbuild/protobuf/wkt';
	import { User } from '@lucide/svelte';

	import { registry } from '#gen/registry';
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
	import { createQuery } from '#lib/pki-query';
	import { skipToken } from '#lib/pki-query';
	import {
		derToPem,
		formatDate,
		getShortName,
		sanitizeFilename
	} from '#lib/utils/formatters';
	import type { Certificate } from '#proto/otpki/common/core/certificate/v1/certificate_pb';
	import { IssuingProtocol } from '#proto/otpki/common/core/certificate/v1/certificate_pb';
	import type { CertificateAuthorityArtifact } from '#proto/otpki/common/core/certificate_authority/v1/certificate_authority_pb';
	import {
		type EndEntity,
		EndEntityStatus
	} from '#proto/otpki/common/core/end_entity/v1/end_entity_pb';
	import { getEndEntityCertificates } from '#proto/otpki/public/issuance/end_entity/v1/end_entity-EndEntityService_connectquery';

	interface Props {
		endEntity?: EndEntity | null;
	}

	let { endEntity }: Props = $props();

	const certificatesQuery = $derived(
		createQuery(getEndEntityCertificates, () =>
			endEntity ? { endEntityId: endEntity.id } : skipToken
		)
	);

	const certificates = $derived(certificatesQuery.data?.certificates ?? []);

	function formatEnumName(value: unknown): string {
		const s = String(value ?? '');
		const last = s.split('_').pop() ?? s;
		return last
			.toLowerCase()
			.replace(/-/g, ' ')
			.replace(/\b\w/g, (c) => c.toUpperCase());
	}

	function providerConfigJson(providerConfig: Any | undefined): string | null {
		if (!providerConfig) return null;
		const message = anyUnpack(providerConfig, registry);
		if (!message) return null;
		const schema = registry.getMessage(message.$typeName);
		if (!schema) return null;
		return JSON.stringify(toJson(schema, message, { registry }), null, 2);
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

	function artifactAsDer(artifact: CertificateAuthorityArtifact): Uint8Array {
		const fmt = (artifact.format || '').toLowerCase();
		if (fmt.includes('pem')) {
			const text = new TextDecoder().decode(artifact.data);
			const base64 =
				text
					.match(
						/-----BEGIN [^\n]*-----\n([\s\S]*?)\n-----END [^\n]*-----/
					)?.[1]
					?.replace(/\n/g, '') ?? '';
			return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
		}
		return artifact.data;
	}

	function certFileName(cert: Certificate, suffix = ''): string {
		const base = sanitizeFilename(getShortName(cert));
		return `${base}${suffix ? `_${suffix}` : ''}.pem`;
	}

	function downloadCert(cert: Certificate) {
		const artifact = cert.certificateChain[0];
		if (!artifact) return;
		const fmt = (artifact.format || '').toLowerCase();
		const content = fmt.includes('pem')
			? new TextDecoder().decode(artifact.data)
			: derToPem(artifactAsDer(artifact), 'CERTIFICATE');
		triggerDownload(content, certFileName(cert), 'application/x-pem-file');
	}

	function downloadChain(cert: Certificate) {
		if (!cert.certificateChain.length) return;
		const pemParts = cert.certificateChain.map((artifact) => {
			const fmt = (artifact.format || '').toLowerCase();
			return fmt.includes('pem')
				? new TextDecoder().decode(artifact.data)
				: derToPem(artifactAsDer(artifact), 'CERTIFICATE');
		});
		triggerDownload(
			pemParts.join('\n'),
			certFileName(cert, 'chain'),
			'application/x-pem-file'
		);
	}

	function certStatus(cert: Certificate): {
		label: string;
		variant: 'default' | 'secondary' | 'destructive' | 'outline';
	} {
		if (cert.revocationMetadata?.revokedAt) {
			return {
				label: `Revoked: ${cert.revocationMetadata.revocationReason || 'Unspecified'}`,
				variant: 'destructive'
			};
		}
		const notAfter = cert.notAfter
			? new Date(
					Number(cert.notAfter.seconds) * 1000 +
						Math.floor((cert.notAfter.nanos ?? 0) / 1000000)
				)
			: null;
		if (notAfter && notAfter < new Date()) {
			return { label: 'Expired', variant: 'destructive' };
		}
		return { label: 'Active', variant: 'default' };
	}
</script>

<div class="relative p-6">
	{#if endEntity}
		<div class="space-y-4">
			<!-- End Entity Details -->
			<Collapsible open={true}>
				<Card class="py-0">
					<CollapsibleTrigger class="w-full">
						<div
							class="flex items-center justify-between p-4 transition-colors hover:bg-muted/50"
						>
							<div class="flex items-center gap-2">
								<User class="h-4 w-4" />
								<h3 class="text-sm font-medium">Details</h3>
							</div>
							<Badge variant="secondary">
								{formatEnumName(EndEntityStatus[endEntity.status])}
							</Badge>
						</div>
					</CollapsibleTrigger>
					<CollapsibleContent>
						<div class="space-y-4 p-4 pt-0">
							<div>
								<h3 class="text-lg font-semibold">
									{endEntity.displayName ||
										endEntity.loginId ||
										`End Entity ${endEntity.id}`}
								</h3>
								<p class="text-sm text-muted-foreground">
									ID: {endEntity.id}
								</p>
								{#if endEntity.description}
									<p class="mt-1 text-sm text-muted-foreground">
										{endEntity.description}
									</p>
								{/if}
							</div>

							<Separator />

							<div class="grid grid-cols-1 gap-4 text-sm md:grid-cols-2">
								<div class="space-y-3">
									<h4 class="font-medium">Basic Information</h4>
									<div class="space-y-2 pl-4">
										<div>
											<span class="text-muted-foreground">Login ID:</span>
											<p class="font-mono text-xs">
												{endEntity.loginId || '—'}
											</p>
										</div>
										{#if endEntity.email}
											<div>
												<span class="text-muted-foreground">Email:</span>
												<p class="font-mono text-xs">{endEntity.email}</p>
											</div>
										{/if}
										<div>
											<span class="text-muted-foreground">Provider Type:</span>
											<p class="font-mono text-xs">
												{endEntity.providerId || '—'}
											</p>
										</div>
									</div>
								</div>

								<div class="space-y-3">
									<h4 class="font-medium">Configuration</h4>
									<div class="space-y-2 pl-4">
										<div>
											<span class="text-muted-foreground"
												>End Entity Profile:</span
											>
											<p class="font-mono text-xs">
												{endEntity.endEntityProfileId || '—'}
											</p>
										</div>
										<div>
											<span class="text-muted-foreground"
												>Certificate Profile:</span
											>
											<p class="font-mono text-xs">
												{endEntity.certificateProfileId || '—'}
											</p>
										</div>
										<div>
											<span class="text-muted-foreground"
												>Certificate Authority:</span
											>
											<p class="font-mono text-xs">
												{endEntity.certificateAuthorityId || '—'}
											</p>
										</div>
									</div>
								</div>

								{#if endEntity.publisherIds?.length}
									<div class="space-y-3">
										<h4 class="font-medium">Publishers</h4>
										<ul class="space-y-1 pl-4">
											{#each endEntity.publisherIds as pubId (pubId)}
												<li class="font-mono text-xs">{pubId}</li>
											{/each}
										</ul>
									</div>
								{/if}

								<div class="space-y-3">
									<h4 class="font-medium">Validity</h4>
									<div class="space-y-2 pl-4">
										{#if endEntity.validityStartDate}
											<div>
												<span class="text-muted-foreground">Start:</span>
												<p class="font-mono text-xs">
													{formatDate(endEntity.validityStartDate)}
												</p>
											</div>
										{/if}
										{#if endEntity.validityEndDate}
											<div>
												<span class="text-muted-foreground">End:</span>
												<p class="font-mono text-xs">
													{formatDate(endEntity.validityEndDate)}
												</p>
											</div>
										{/if}
									</div>
								</div>

								<div class="space-y-3">
									<h4 class="font-medium">Metadata</h4>
									<div class="space-y-2 pl-4">
										<div>
											<span class="text-muted-foreground"
												>Remaining Requests:</span
											>
											<p class="font-mono text-xs">
												{endEntity.remainingRequests ?? '—'}
											</p>
										</div>
										<div>
											<span class="text-muted-foreground">Created:</span>
											<p class="font-mono text-xs">
												{formatDate(endEntity.createdAt)}
											</p>
										</div>
										<div>
											<span class="text-muted-foreground">Updated:</span>
											<p class="font-mono text-xs">
												{formatDate(endEntity.updatedAt)}
											</p>
										</div>
									</div>
								</div>
							</div>

							{#if endEntity.providerConfig}
								{@const configJson = providerConfigJson(
									endEntity.providerConfig
								)}
								{#if configJson}
									<Separator />
									<div class="space-y-2">
										<h4 class="font-medium">Provider Configuration</h4>
										<pre
											class="max-h-64 overflow-auto rounded bg-muted p-2 font-mono text-xs">{configJson}</pre>
									</div>
								{/if}
							{/if}
						</div>
					</CollapsibleContent>
				</Card>
			</Collapsible>

			<!-- Certificates -->
			<Collapsible open={true}>
				<Card class="py-0">
					<CollapsibleTrigger class="w-full">
						<div
							class="flex items-center justify-between p-4 transition-colors hover:bg-muted/50"
						>
							<div class="flex items-center gap-2">
								<h3 class="text-sm font-medium">Certificates</h3>
							</div>
							<Badge variant="secondary" class="text-xs">
								{certificates.length}
							</Badge>
						</div>
					</CollapsibleTrigger>
					<CollapsibleContent>
						<div class="w-full p-4 pt-0">
							{#if certificatesQuery.isLoading}
								<div class="space-y-2">
									<Skeleton class="h-16 w-full" />
									<Skeleton class="h-16 w-full" />
								</div>
							{:else if certificatesQuery.error}
								<Alert variant="destructive">
									<p>Failed to load certificates</p>
									<p class="mt-1 text-sm text-muted-foreground">
										{certificatesQuery.error.message}
									</p>
								</Alert>
							{:else if certificates.length === 0}
								<Alert>
									<p>No certificates have been issued for this end entity.</p>
								</Alert>
							{:else}
								<ScrollArea class="h-128 w-full">
									<div class="space-y-3">
										{#each certificates as cert (cert.id)}
											{@const status = certStatus(cert)}
											<Card class="p-4">
												<div class="flex items-start justify-between gap-3">
													<div class="min-w-0 flex-1">
														<div class="mb-1 flex items-center gap-2">
															<h4 class="truncate text-sm font-semibold">
																{getShortName(cert)}
															</h4>
															<Badge variant={status.variant} class="text-xs">
																{status.label}
															</Badge>
														</div>
														<div
															class="space-y-0.5 text-xs text-muted-foreground"
														>
															{#if cert.serialDisplay}
																<p class="font-mono">{cert.serialDisplay}</p>
															{/if}
															{#if cert.subjectDisplay}
																<p>Subject: {cert.subjectDisplay}</p>
															{/if}
															{#if cert.issuerDisplay}
																<p>Issuer: {cert.issuerDisplay}</p>
															{/if}
															{#if cert.issuanceMetadata?.protocolUsed}
																<p>
																	Protocol:
																	{formatEnumName(
																		IssuingProtocol[
																			cert.issuanceMetadata.protocolUsed
																		]
																	)}
																</p>
															{/if}
															<p>
																{formatDate(cert.notBefore)} — {formatDate(
																	cert.notAfter
																)}
															</p>
														</div>
													</div>
													<div class="flex shrink-0 flex-col gap-1">
														<Button
															variant="ghost"
															size="sm"
															disabled={!cert.certificateChain.length}
															onclick={() => downloadCert(cert)}
														>
															Download
														</Button>
														{#if cert.certificateChain.length > 1}
															<Button
																variant="ghost"
																size="sm"
																onclick={() => downloadChain(cert)}
															>
																Chain
															</Button>
														{/if}
													</div>
												</div>
											</Card>
										{/each}
									</div>
								</ScrollArea>
							{/if}
						</div>
					</CollapsibleContent>
				</Card>
			</Collapsible>
		</div>
	{/if}
</div>
