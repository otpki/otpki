<script lang="ts">
	import { ConnectError } from '@connectrpc/connect';
	import {
		ClipboardCopy,
		Download,
		FileSignature,
		KeyRound,
		Search
	} from '@lucide/svelte';
	import { SvelteURL } from 'svelte/reactivity';
	import { toast } from 'svelte-sonner';

	import EnumBadge from '#lib/components/badges/EnumBadge.svelte';
	import SecretField from '#lib/components/form/SecretField.svelte';
	import * as Alert from '#lib/components/shadcn/ui/alert';
	import { Button } from '#lib/components/shadcn/ui/button';
	import * as Card from '#lib/components/shadcn/ui/card';
	import { Input } from '#lib/components/shadcn/ui/input';
	import { Label } from '#lib/components/shadcn/ui/label';
	import * as RadioGroup from '#lib/components/shadcn/ui/radio-group';
	import * as Select from '#lib/components/shadcn/ui/select';
	import {
		createMutation,
		createQuery,
		skipToken,
		useQueryClient
	} from '#lib/pki-query';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import {
		downloadCertificateChain,
		downloadKeystore
	} from '#lib/utils/cert-download';
	import { formatDate, sanitizeFilename } from '#lib/utils/formatters';
	import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';
	import { EndEntityStatus } from '#proto/otpki/common/core/end_entity/v1/end_entity_pb';
	import { KeystoreFormat } from '#proto/otpki/common/core/enroller/v1/enroller_pb';
	import {
		enroll,
		getEnrollmentStatus
	} from '#proto/otpki/public/enrollment/enroller/v1/enroller-EnrollerService_connectquery';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';

	setHeaderTitle('Enrollment Status');

	const auth = getAuthContext();
	const canEnroll = $derived(auth.can(Resource.END_ENTITY, Action.ENROLL));

	type LookupType = 'requestId' | 'endEntityId' | 'loginId';

	const lookupTypes: { value: LookupType; label: string; param: string }[] = [
		{ value: 'requestId', label: 'Request ID', param: 'requestId' },
		{ value: 'endEntityId', label: 'End Entity ID', param: 'endEntityId' },
		{ value: 'loginId', label: 'Login ID', param: 'loginId' }
	];

	// The deferred-enrollment flow deep-links here with ?requestId=..., so pick
	// the lookup type off whichever param arrived.
	const initialType =
		lookupTypes.find((t) => page.url.searchParams.get(t.param))?.value ??
		'requestId';
	let lookupType = $state<LookupType>(initialType);
	let lookupValue = $state(
		page.url.searchParams.get(
			lookupTypes.find((t) => t.value === initialType)?.param ?? 'requestId'
		) ?? ''
	);
	let lookupPassword = $state('');
	let submitted = $state<{
		type: LookupType;
		value: string;
		password: string;
	} | null>(
		lookupValue ? { type: initialType, value: lookupValue, password: '' } : null
	);

	const statusQuery = createQuery(
		getEnrollmentStatus,
		() => {
			if (!submitted) return skipToken;
			switch (submitted.type) {
				case 'requestId':
					return { requestId: submitted.value };
				case 'endEntityId':
					return {
						endEntityId: submitted.value,
						password: submitted.password
					};
				case 'loginId':
					return { loginId: submitted.value, password: submitted.password };
			}
		},
		// Status is time-sensitive (approval/issuance happen out-of-band), so
		// never serve a stale result. skipToken above keeps the query disabled
		// until a lookup is submitted; `enabled` in static options is evaluated
		// once and would latch false.
		{
			retry: false,
			staleTime: 0,
			gcTime: 0,
			refetchOnMount: 'always',
			refetchOnWindowFocus: true
		}
	);

	const enrollment = $derived(statusQuery.data?.enrollment);
	const endEntity = $derived(enrollment?.endEntity);
	const certificate = $derived(enrollment?.certificate);
	const requestId = $derived(
		enrollment?.requestId ||
			(submitted?.type === 'requestId' ? submitted.value : undefined)
	);

	function syncUrl(type: LookupType, value: string) {
		const param = lookupTypes.find((t) => t.value === type)?.param;
		if (!param) return;
		const url = new SvelteURL(page.url.href);
		url.search = `?${param}=${encodeURIComponent(value)}`;
		// eslint-disable-next-line svelte/no-navigation-without-resolve -- path comes from page.url
		goto(`${url.pathname}${url.search}`, {
			replaceState: true,
			reset: false
		});
	}

	// An end entity can hold several pending requests; switch the lookup to a
	// specific one so its stored request can be claimed or inspected.
	function viewRequest(id: string) {
		lookupType = 'requestId';
		lookupValue = id;
		submitted = { type: 'requestId', value: id, password: '' };
		syncUrl('requestId', id);
	}

	function submitLookup() {
		const value = lookupValue.trim();
		if (!value) return;
		if (
			submitted?.type === lookupType &&
			submitted.value === value &&
			submitted.password === lookupPassword
		) {
			// Same lookup as currently shown: explicitly refetch so a stale
			// "pending"/"not found" result is not reused.
			statusQuery.refetch();
			return;
		}
		submitted = { type: lookupType, value, password: lookupPassword };
		syncUrl(lookupType, value);
	}

	// Claims can change end entity state (issuance → GENERATED, recovery claim
	// consumes KEY_RECOVERY), so refresh the cached EE queries other pages use.
	const queryClient = useQueryClient();
	function invalidateEndEntityQueries() {
		queryClient.invalidateQueries({
			predicate: (query) =>
				query.queryKey[0] === 'connect-query' &&
				['GetEndEntity', 'GetEndEntityList', 'GetCertificateList'].includes(
					(query.queryKey[1] as { methodName?: string } | undefined)
						?.methodName ?? ''
				)
		});
	}

	// Claiming issuance re-enrolls with just the request_id; the stored CSR is
	// recovered server-side. If the CA/key is offline the backend defers to a
	// new pending request record whose ID becomes the tracking handle.
	const claimMutation = createMutation(enroll);

	async function claimCertificate() {
		const id = requestId;
		if (!id || claimMutation.isPending) return;
		try {
			const resp = await claimMutation.mutateAsync({
				enrollment: { requestId: id }
			});
			const result = resp.enrollment;
			if (result?.keystore?.data?.length) {
				const baseName = sanitizeFilename(
					result.endEntity?.loginId ||
						result.endEntity?.displayName ||
						'keystore'
				);
				downloadKeystore(result.keystore, baseName);
				toast.success('Keystore downloaded', {
					description:
						'The private key and certificate were downloaded as a keystore.'
				});
			} else if (result?.certificate) {
				toast.success('Certificate issued', {
					description: 'Issuance completed successfully.'
				});
			} else if (result?.requestId) {
				toast.info('Issuance pending', {
					description:
						'The certificate authority or key is unavailable. The request stays pending until issuance succeeds.'
				});
			}
			invalidateEndEntityQueries();
			const nextId = result?.requestId ?? id;
			lookupType = 'requestId';
			lookupValue = nextId;
			if (nextId !== submitted?.value || submitted.type !== 'requestId') {
				submitted = { type: 'requestId', value: nextId, password: '' };
				syncUrl('requestId', nextId);
			} else {
				statusQuery.refetch();
			}
		} catch (err) {
			toast.error('Certificate request failed', {
				description: err instanceof ConnectError ? err.message : String(err)
			});
		}
	}

	function statusName(status: number | undefined): string {
		const raw = EndEntityStatus[status ?? 0] ?? 'UNSPECIFIED';
		return raw
			.replace(/^END_ENTITY_STATUS_/, '')
			.toLowerCase()
			.replace(/_/g, ' ')
			.replace(/\b\w/g, (c) => c.toUpperCase());
	}

	const statusHint = $derived.by(() => {
		switch (endEntity?.status) {
			case EndEntityStatus.WAITING_FOR_APPROVAL:
				return 'This request is awaiting approval. An approver can action it from the work items list on the Home page.';
			case EndEntityStatus.NEW:
				return requestId
					? 'Approved. Request the certificate below to issue it with the stored signing request.'
					: 'The end entity is approved and waiting on a certificate. Enroll again with a certificate request to issue one.';
			case EndEntityStatus.FAILED:
				return 'Certificate issuance failed for this end entity.';
			case EndEntityStatus.REVOKED:
				return 'This end entity has been revoked.';
			case EndEntityStatus.KEY_RECOVERY:
				return 'This end entity is marked for key recovery. Claim the archived private key below.';
			default:
				return undefined;
		}
	});

	// A request_id claim is possible once the request is approved (or deferred
	// pending CA availability) and no certificate has been issued yet.
	const canClaim = $derived(
		canEnroll &&
			!!requestId &&
			!!endEntity &&
			!certificate &&
			(endEntity.status === EndEntityStatus.NEW ||
				endEntity.status === EndEntityStatus.FAILED)
	);

	// Key recovery claim: the EE password authenticates the claim; the optional
	// keystore password protects the downloaded archive and defaults to the EE
	// password.
	let recoveryPassword = $state('');
	let keystorePassword = $state('');
	let recoveryFormat = $state<string>('KEYSTORE_FORMAT_PKCS12');
	const recoveryMutation = createMutation(enroll);

	const canRecoverKey = $derived(
		canEnroll &&
			!!endEntity?.id &&
			endEntity.status === EndEntityStatus.KEY_RECOVERY
	);

	async function recoverKey() {
		const ee = endEntity;
		if (!ee?.id || recoveryMutation.isPending) return;
		try {
			const resp = await recoveryMutation.mutateAsync({
				enrollment: {
					endEntityId: ee.id,
					keyRecovery: {
						keystoreFormat:
							KeystoreFormat[
								recoveryFormat.replace(
									/^KEYSTORE_FORMAT_/,
									''
								) as keyof typeof KeystoreFormat
							] ?? KeystoreFormat.PKCS12,
						keystorePassword
					}
				},
				password: recoveryPassword || lookupPassword
			});
			const result = resp.enrollment;
			if (result?.keystore?.data?.length) {
				const baseName = sanitizeFilename(
					result.endEntity?.loginId ||
						result.endEntity?.displayName ||
						'keystore'
				);
				downloadKeystore(result.keystore, baseName);
				toast.success('Key recovered', {
					description:
						'The archived private key was downloaded. The end entity returned to GENERATED.'
				});
				statusQuery.refetch();
			} else {
				toast.info('Recovery completed', {
					description: 'No keystore was returned.'
				});
				statusQuery.refetch();
			}
			invalidateEndEntityQueries();
		} catch (err) {
			toast.error('Key recovery failed', {
				description: err instanceof ConnectError ? err.message : String(err)
			});
		}
	}

	async function copyToClipboard(text: string | undefined) {
		if (!text) return;
		await navigator.clipboard.writeText(text);
		toast.success('Copied to clipboard');
	}

	function downloadCertificate() {
		const chain = certificate?.certificateChain;
		if (!chain?.length) return;
		const baseName = sanitizeFilename(
			endEntity?.loginId ||
				endEntity?.displayName ||
				certificate?.id ||
				'certificate'
		);
		downloadCertificateChain(chain, baseName);
	}
</script>

<div class="mx-auto mt-8 max-w-4xl space-y-6 px-4">
	<Card.Root>
		<Card.Header>
			<Card.Title>Check Request Status</Card.Title>
			<Card.Description>
				Enter the request ID returned when the enrollment was submitted, or look
				up by end entity or login ID.
			</Card.Description>
		</Card.Header>
		<Card.Content>
			<form
				class="space-y-4"
				onsubmit={(e) => {
					e.preventDefault();
					submitLookup();
				}}
			>
				<RadioGroup.Root
					class="flex flex-wrap gap-6"
					value={lookupType}
					onValueChange={(v: string) => (lookupType = v as LookupType)}
				>
					{#each lookupTypes as t (t.value)}
						<div class="flex items-center gap-2">
							<RadioGroup.Item value={t.value} id={`lookup-${t.value}`} />
							<Label for={`lookup-${t.value}`}>{t.label}</Label>
						</div>
					{/each}
				</RadioGroup.Root>
				<div class="flex gap-2">
					<Label for="enrollment-lookup" class="sr-only">
						{lookupTypes.find((t) => t.value === lookupType)?.label}
					</Label>
					{#if lookupType === 'requestId'}
						<SecretField
							id="enrollment-lookup"
							class="min-w-0 flex-1 font-mono"
							placeholder="Request ID"
							bind:value={lookupValue}
							alwaysEditable
						/>
					{:else}
						<Input
							id="enrollment-lookup"
							class="font-mono"
							placeholder={lookupTypes.find((t) => t.value === lookupType)
								?.label}
							bind:value={lookupValue}
						/>
					{/if}
					<Button type="submit" disabled={!lookupValue.trim()}>
						<Search class="mr-2 size-4" />
						Check
					</Button>
				</div>
				{#if lookupType !== 'requestId'}
					<div class="space-y-1">
						<Label for="enrollment-lookup-password" class="sr-only"
							>End entity password</Label
						>
						<SecretField
							id="enrollment-lookup-password"
							placeholder="End entity password"
							bind:value={lookupPassword}
							alwaysEditable
						/>
						<p class="text-xs text-muted-foreground">
							Required when the end entity has a password set. Request ID
							lookups do not need it; the request ID is the credential.
						</p>
					</div>
				{/if}
			</form>
		</Card.Content>
	</Card.Root>

	{#if statusQuery.isPending && submitted}
		<Card.Root>
			<Card.Content class="py-8 text-center text-muted-foreground">
				Checking status…
			</Card.Content>
		</Card.Root>
	{:else if statusQuery.error}
		<Alert.Root variant="destructive">
			<Alert.Title>Lookup failed</Alert.Title>
			<Alert.Description>
				{statusQuery.error instanceof ConnectError
					? statusQuery.error.message
					: String(statusQuery.error)}
			</Alert.Description>
		</Alert.Root>
	{:else if enrollment}
		<Card.Root>
			<Card.Header>
				<Card.Title class="flex items-center gap-3">
					Enrollment Status
					{#if endEntity}
						<EnumBadge
							name={statusName(endEntity.status)}
							value={endEntity.status}
						/>
					{/if}
				</Card.Title>
				{#if statusHint}
					<Card.Description>{statusHint}</Card.Description>
				{/if}
			</Card.Header>
			<Card.Content class="space-y-4">
				{#if requestId}
					<div class="flex items-center justify-between gap-4 border-b pb-3">
						<div class="min-w-0 flex-1 space-y-1">
							<Label for="enrollment-request-id" class="text-muted-foreground">
								Request ID
							</Label>
							<SecretField
								id="enrollment-request-id"
								value={requestId}
								readonly
								alwaysEditable
								class="font-mono"
							/>
						</div>
						<Button
							variant="ghost"
							size="icon"
							aria-label="Copy request ID"
							onclick={() => copyToClipboard(requestId)}
						>
							<ClipboardCopy class="size-4" />
						</Button>
					</div>
				{/if}

				{#if endEntity}
					<div class="grid grid-cols-2 gap-4">
						<div>
							<div class="text-sm font-medium text-muted-foreground">
								End Entity
							</div>
							<div class="text-sm">
								{endEntity.displayName || endEntity.loginId || endEntity.id}
							</div>
						</div>
						{#if endEntity.loginId}
							<div>
								<div class="text-sm font-medium text-muted-foreground">
									Login ID
								</div>
								<div class="font-mono text-sm">{endEntity.loginId}</div>
							</div>
						{/if}
						{#if endEntity.id}
							<div>
								<div class="text-sm font-medium text-muted-foreground">
									End Entity ID
								</div>
								<div class="font-mono text-sm">{endEntity.id}</div>
							</div>
						{/if}
						{#if endEntity.providerId}
							<div>
								<div class="text-sm font-medium text-muted-foreground">
									Provider
								</div>
								<div class="text-sm">{endEntity.providerId}</div>
							</div>
						{/if}
					</div>
				{/if}

				{#if certificate}
					<div class="space-y-3 border-t pt-4">
						<div class="text-sm font-medium">Issued Certificate</div>
						<div class="grid grid-cols-2 gap-4">
							{#if certificate.subjectDisplay}
								<div>
									<div class="text-sm font-medium text-muted-foreground">
										Subject
									</div>
									<div class="text-sm">{certificate.subjectDisplay}</div>
								</div>
							{/if}
							{#if certificate.issuerDisplay}
								<div>
									<div class="text-sm font-medium text-muted-foreground">
										Issuer
									</div>
									<div class="text-sm">{certificate.issuerDisplay}</div>
								</div>
							{/if}
							{#if certificate.serialDisplay}
								<div>
									<div class="text-sm font-medium text-muted-foreground">
										Serial
									</div>
									<div class="font-mono text-sm">
										{certificate.serialDisplay}
									</div>
								</div>
							{/if}
							{#if certificate.notAfter}
								<div>
									<div class="text-sm font-medium text-muted-foreground">
										Valid Until
									</div>
									<div class="text-sm">{formatDate(certificate.notAfter)}</div>
								</div>
							{/if}
						</div>
						{#if certificate.certificateChain?.length}
							<Button variant="outline" onclick={downloadCertificate}>
								<Download class="mr-2 size-4" />
								Download Certificate
							</Button>
						{/if}
					</div>
				{/if}

				{#if (enrollment?.pendingRequestIds?.length ?? 0) > 1}
					<div class="border-t pt-4">
						<div class="text-sm font-medium">Pending Requests</div>
						<p class="mt-1 mb-2 text-xs text-muted-foreground">
							This end entity has multiple outstanding requests. Each issues its
							own certificate and consumes one enrollment request.
						</p>
						<div class="space-y-1">
							{#each enrollment?.pendingRequestIds ?? [] as pendingId, index (pendingId)}
								<div class="flex items-center gap-2">
									<Label for={`pending-request-${index}`} class="sr-only"
										>Pending request {index + 1} ID</Label
									>
									<SecretField
										id={`pending-request-${index}`}
										value={pendingId}
										readonly
										alwaysEditable
										class="min-w-0 flex-1 font-mono"
									/>
									{#if pendingId === requestId}
										<span class="text-xs text-muted-foreground">Current</span>
									{:else}
										<Button
											variant="outline"
											onclick={() => viewRequest(pendingId)}>View</Button
										>
									{/if}
								</div>
							{/each}
						</div>
					</div>
				{/if}

				{#if canRecoverKey}
					<div class="space-y-3 border-t pt-4">
						<div class="text-sm font-medium">Recover Private Key</div>
						<p class="text-sm text-muted-foreground">
							Downloads the archived private key and certificate as a keystore.
							The end entity returns to GENERATED after a successful claim.
						</p>
						<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
							<div class="space-y-1">
								<Label for="recovery-format">Format</Label>
								<Select.Root
									type="single"
									value={recoveryFormat}
									onValueChange={(v) => v && (recoveryFormat = v)}
								>
									<Select.Trigger id="recovery-format" class="w-full">
										{recoveryFormat === 'KEYSTORE_FORMAT_PKCS12'
											? 'PKCS#12'
											: 'PEM'}
									</Select.Trigger>
									<Select.Content>
										<Select.Item value="KEYSTORE_FORMAT_PKCS12" label="PKCS#12">
											PKCS#12
										</Select.Item>
										<Select.Item value="KEYSTORE_FORMAT_PEM" label="PEM">
											PEM
										</Select.Item>
									</Select.Content>
								</Select.Root>
							</div>
							<div class="space-y-1">
								<Label for="recovery-ee-password">End Entity Password</Label>
								<SecretField
									id="recovery-ee-password"
									placeholder=""
									bind:value={recoveryPassword}
									alwaysEditable
								/>
							</div>
							<div class="space-y-1">
								<Label for="recovery-keystore-password">
									Keystore Password
								</Label>
								<SecretField
									id="recovery-keystore-password"
									placeholder="Defaults to end entity password"
									bind:value={keystorePassword}
									alwaysEditable
								/>
							</div>
						</div>
						<Button onclick={recoverKey} disabled={recoveryMutation.isPending}>
							<KeyRound class="mr-2 size-4" />
							{recoveryMutation.isPending
								? 'Recovering…'
								: 'Recover & Download Key'}
						</Button>
					</div>
				{/if}

				{#if canClaim}
					<div class="border-t pt-4">
						<Button
							onclick={claimCertificate}
							disabled={claimMutation.isPending}
						>
							<FileSignature class="mr-2 size-4" />
							{claimMutation.isPending ? 'Requesting…' : 'Request Certificate'}
						</Button>
						<p class="mt-2 text-sm text-muted-foreground">
							Issues the certificate using the signing request stored with this
							request; no need to upload it again.
						</p>
					</div>
				{/if}
			</Card.Content>
		</Card.Root>
	{/if}
</div>
