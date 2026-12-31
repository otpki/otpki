<script lang="ts">
	import {
		DownloadIcon,
		EllipsisIcon,
		FileXIcon,
		PowerIcon,
		PowerOffIcon,
		RefreshCwIcon,
		ShieldAlertIcon,
		SquarePen,
		Trash2Icon,
		UploadIcon
	} from '@lucide/svelte';
	import { toast } from 'svelte-sonner';

	import { Button } from '#lib/components/shadcn/ui/button';
	import { Checkbox } from '#lib/components/shadcn/ui/checkbox';
	import * as Dialog from '#lib/components/shadcn/ui/dialog';
	import * as DropdownMenu from '#lib/components/shadcn/ui/dropdown-menu';
	import { Input } from '#lib/components/shadcn/ui/input';
	import { Label } from '#lib/components/shadcn/ui/label';
	import { Textarea } from '#lib/components/shadcn/ui/textarea';
	import ActionsMenu from '#lib/components/table/ActionsMenu.svelte';
	import SnapshotActions from '#lib/components/table/SnapshotActions.svelte';
	import { createMutation, useQueryClient } from '#lib/pki-query';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import type { TableView } from '#lib/types/components/table.svelte';
	import { derToPem, sanitizeFilename } from '#lib/utils/formatters';
	import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';
	import type {
		CertificateAuthority,
		CertificateAuthorityArtifact
	} from '#proto/otpki/common/core/certificate_authority/v1/certificate_authority_pb';
	import {
		activateCertificateAuthority,
		activateCertificateAuthorityRollover,
		cancelCertificateAuthorityRollover,
		createRevocationList,
		deactivateCertificateAuthority,
		deleteCertificateAuthority,
		generateCertificateAuthoritySigningRequest,
		getCurrentRevocationLists,
		importCertificateAuthorityCertificate,
		prepareCertificateAuthorityRollover,
		renewCertificateAuthority,
		revokeCertificateAuthority
	} from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority-CertificateAuthorityService_connectquery';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';

	let {
		data,
		view,
		snapshotSelected = $bindable()
	}: {
		data?: CertificateAuthority;
		view?: TableView;
		snapshotSelected?: (() => void) | undefined;
	} = $props();

	const auth = getAuthContext();
	const queryClient = useQueryClient();

	const canRead = $derived(
		auth.can(Resource.CERTIFICATE_AUTHORITY, Action.READ)
	);
	const canUpdate = $derived(
		auth.can(Resource.CERTIFICATE_AUTHORITY, Action.UPDATE)
	);
	const canRevoke = $derived(
		auth.can(Resource.CERTIFICATE_AUTHORITY, Action.REVOKE)
	);
	const canDelete = $derived(
		auth.can(Resource.CERTIFICATE_AUTHORITY, Action.DELETE)
	);
	const canSnapshot = $derived(
		canRead || auth.can(Resource.CERTIFICATE_AUTHORITY, Action.CREATE)
	);

	let snapshotOpen = $state(false);
	let snapshotScoped = $state(false);
	$effect(() => {
		snapshotSelected =
			view?.selection && canSnapshot
				? () => {
						snapshotScoped = true;
						snapshotOpen = true;
					}
				: undefined;
	});

	function invalidateCAList() {
		queryClient.invalidateQueries({
			predicate: (query) => {
				if (query.queryKey.length !== 2) return false;
				const queryData = query.queryKey[1] as { [key: string]: unknown };

				return (
					query.queryKey[0] === 'connect-query' &&
					queryData['methodName'] === 'GetCertificateAuthorityList'
				);
			}
		});
	}

	function invalidateCAGet() {
		queryClient.invalidateQueries({
			predicate: (query) => {
				if (query.queryKey.length !== 2) return false;
				const queryData = query.queryKey[1] as { [key: string]: unknown };

				return (
					query.queryKey[0] === 'connect-query' &&
					queryData['methodName'] === 'GetCertificateAuthority'
				);
			}
		});
	}

	function invalidateBoth() {
		invalidateCAList();
		invalidateCAGet();
	}

	function invalidateWorkItems() {
		queryClient.invalidateQueries({
			predicate: (query) => {
				if (query.queryKey.length !== 2) return false;
				const queryData = query.queryKey[1] as { [key: string]: unknown };

				return (
					query.queryKey[0] === 'connect-query' &&
					queryData['methodName'] === 'GetWorkItemList'
				);
			}
		});
	}

	function downloadArtifact(
		name: string,
		artifact: CertificateAuthorityArtifact
	) {
		if (!artifact?.data) return;
		const format = (artifact.format || '').toLowerCase();
		const ext = format.includes('pem') ? '.pem' : '.der';
		const mime = format.includes('pem')
			? 'application/x-pem-file'
			: 'application/octet-stream';
		const blob = new Blob([artifact.data as BlobPart], { type: mime });
		const url = URL.createObjectURL(blob);
		const a = document.createElement('a');
		a.href = url;
		a.download = `${sanitizeFilename(name)}_${artifact.format || 'artifact'}${ext}`;
		document.body.appendChild(a);
		a.click();
		document.body.removeChild(a);
		URL.revokeObjectURL(url);
	}

	function formatAsArtifact(
		file: File,
		content: Uint8Array
	): { format: string; data: Uint8Array } {
		const name = file.name.toLowerCase();
		const text = new TextDecoder().decode(content);
		if (text.includes('-----BEGIN')) {
			if (name.endsWith('.p7b') || name.endsWith('.p7c')) {
				return { format: 'pkcs7-pem', data: content };
			}
			if (name.endsWith('.csr') || text.includes('CERTIFICATE REQUEST')) {
				return { format: 'pkcs10-pem', data: content };
			}
			return { format: 'x509-pem', data: content };
		}
		if (name.endsWith('.p7b') || name.endsWith('.p7c')) {
			return { format: 'pkcs7-der', data: content };
		}
		return { format: 'x509-der', data: content };
	}

	// CSR
	const csrMutation = createMutation(
		generateCertificateAuthoritySigningRequest,
		{
			onSuccess: (result) => {
				if (result?.signingRequest) {
					const artifact = result.signingRequest;
					if ((artifact.format || '').toLowerCase().includes('pem')) {
						downloadArtifact(data!.name, artifact);
					} else {
						const pem = derToPem(artifact.data, 'CERTIFICATE REQUEST');
						const blob = new Blob([pem], { type: 'application/x-pem-file' });
						const url = URL.createObjectURL(blob);
						const a = document.createElement('a');
						a.href = url;
						a.download = `${sanitizeFilename(data!.name)}_csr.pem`;
						document.body.appendChild(a);
						a.click();
						document.body.removeChild(a);
						URL.revokeObjectURL(url);
					}
					toast.success('CSR downloaded');
				} else {
					toast.success('CSR generated');
				}
				invalidateBoth();
			},
			onError: (error) => toast.error(`CSR failed: ${error.message}`)
		}
	);

	// Import certificate
	let showImportDialog = $state(false);
	let certificateFile = $state<File | null>(null);
	let chainFile = $state<File | null>(null);
	let createLinkCertificate = $state(false);
	let isImporting = $state(false);

	const importCertificateMutation = createMutation(
		importCertificateAuthorityCertificate,
		{
			onSuccess: () => {
				toast.success('Certificate imported');
				closeImportDialog();
				invalidateBoth();
			},
			onError: (error) => toast.error(`Import failed: ${error.message}`),
			onSettled: () => {
				isImporting = false;
			}
		}
	);

	async function handleImportCertificate() {
		if (!certificateFile) {
			toast.error('Select a certificate file');
			return;
		}
		isImporting = true;
		try {
			const cert = new Uint8Array(await certificateFile.arrayBuffer());
			const chain: { format: string; data: Uint8Array }[] = [
				formatAsArtifact(certificateFile, cert)
			];
			if (chainFile) {
				const chainBytes = new Uint8Array(await chainFile.arrayBuffer());
				chain.push(formatAsArtifact(chainFile, chainBytes));
			}
			importCertificateMutation.mutate({
				id: data!.id,
				certificateChain: chain,
				createLinkCertificate
			});
		} catch (error) {
			toast.error(
				`Import failed: ${error instanceof Error ? error.message : String(error)}`
			);
			isImporting = false;
		}
	}

	function closeImportDialog() {
		showImportDialog = false;
		certificateFile = null;
		chainFile = null;
		createLinkCertificate = false;
		isImporting = false;
	}

	// Renew
	const renewMutation = createMutation(renewCertificateAuthority, {
		onSuccess: (result) => {
			if (result?.signingRequest) {
				downloadArtifact(data!.name, result.signingRequest);
				toast.success('Renewal started; signing request downloaded');
			} else {
				toast.success('Renewal completed');
			}
			invalidateBoth();
		},
		onError: (error) => toast.error(`Renewal failed: ${error.message}`)
	});

	// Activate / Deactivate
	const activateMutation = createMutation(activateCertificateAuthority, {
		onSuccess: (result) => {
			if (result?.workItemId) {
				toast.info(`Activation queued as work item ${result.workItemId}`);
				invalidateWorkItems();
			} else {
				toast.success('CA activated');
			}
			invalidateBoth();
		},
		onError: (error) => toast.error(`Activation failed: ${error.message}`)
	});

	const deactivateMutation = createMutation(deactivateCertificateAuthority, {
		onSuccess: (result) => {
			if (result?.workItemId) {
				toast.info(`Deactivation queued as work item ${result.workItemId}`);
				invalidateWorkItems();
			} else {
				toast.success('CA deactivated');
			}
			invalidateBoth();
		},
		onError: (error) => toast.error(`Deactivation failed: ${error.message}`)
	});

	// Revoke
	let showRevokeDialog = $state(false);
	let revokeReason = $state('');
	let revokeIssuedCertificates = $state(false);
	let isRevoking = $state(false);

	const revokeMutation = createMutation(revokeCertificateAuthority, {
		onSuccess: (result) => {
			if (result?.workItemId) {
				toast.info(`Revocation queued as work item ${result.workItemId}`);
				invalidateWorkItems();
			} else {
				toast.success('CA revoked');
			}
			closeRevokeDialog();
			invalidateBoth();
		},
		onError: (error) => toast.error(`Revoke failed: ${error.message}`),
		onSettled: () => {
			isRevoking = false;
		}
	});

	function handleRevoke() {
		if (!revokeReason.trim()) {
			toast.error('Enter a revocation reason');
			return;
		}
		isRevoking = true;
		revokeMutation.mutate({
			id: data!.id,
			reason: revokeReason,
			revokeIssuedCertificates
		});
	}

	function closeRevokeDialog() {
		showRevokeDialog = false;
		revokeReason = '';
		revokeIssuedCertificates = false;
		isRevoking = false;
	}

	// Delete
	const deleteMutation = createMutation(deleteCertificateAuthority, {
		onSuccess: () => {
			toast.success('CA deleted');
			invalidateCAList();
		},
		onError: (error) => toast.error(`Delete failed: ${error.message}`)
	});

	// CRL
	const crlMutation = createMutation(createRevocationList, {
		onSuccess: (result) => {
			if (result?.revocationLists?.length) {
				for (const rl of result.revocationLists) {
					if (rl.artifact) downloadArtifact(data!.name, rl.artifact);
				}
				toast.success(`${result.revocationLists.length} CRL(s) created`);
			} else {
				toast.success('CRL created');
			}
			invalidateBoth();
		},
		onError: (error) => toast.error(`CRL creation failed: ${error.message}`)
	});

	const getCurrentCrlsMutation = createMutation(getCurrentRevocationLists, {
		onSuccess: (result) => {
			if (result?.revocationLists?.length) {
				for (const rl of result.revocationLists) {
					if (rl.artifact) downloadArtifact(data!.name, rl.artifact);
				}
				toast.success(`${result.revocationLists.length} CRL(s) downloaded`);
			} else {
				toast.info('No current CRLs');
			}
			invalidateBoth();
		},
		onError: (error) => toast.error(`CRL fetch failed: ${error.message}`)
	});

	// Rollover
	let showPrepareRolloverDialog = $state(false);
	let rolloverKeyId = $state('');
	let rolloverAlternativeKeyId = $state('');
	let rolloverCreateLink = $state(false);
	let isPreparingRollover = $state(false);

	const prepareRolloverMutation = createMutation(
		prepareCertificateAuthorityRollover,
		{
			onSuccess: () => {
				toast.success('Rollover prepared');
				closePrepareRolloverDialog();
				invalidateBoth();
			},
			onError: (error) =>
				toast.error(`Rollover preparation failed: ${error.message}`),
			onSettled: () => {
				isPreparingRollover = false;
			}
		}
	);

	const activateRolloverMutation = createMutation(
		activateCertificateAuthorityRollover,
		{
			onSuccess: () => {
				toast.success('Rollover activated');
				invalidateBoth();
			},
			onError: (error) =>
				toast.error(`Rollover activation failed: ${error.message}`)
		}
	);

	const cancelRolloverMutation = createMutation(
		cancelCertificateAuthorityRollover,
		{
			onSuccess: () => {
				toast.success('Rollover cancelled');
				invalidateBoth();
			},
			onError: (error) =>
				toast.error(`Rollover cancel failed: ${error.message}`)
		}
	);

	function handlePrepareRollover() {
		if (!rolloverKeyId.trim()) {
			toast.error('Select a rollover key');
			return;
		}
		isPreparingRollover = true;
		prepareRolloverMutation.mutate({
			id: data!.id,
			key: rolloverKeyId,
			createLinkCertificate: rolloverCreateLink,
			...(rolloverAlternativeKeyId.trim()
				? { alternativeKey: rolloverAlternativeKeyId.trim() }
				: {})
		});
	}

	function closePrepareRolloverDialog() {
		showPrepareRolloverDialog = false;
		rolloverKeyId = '';
		rolloverAlternativeKeyId = '';
		rolloverCreateLink = false;
		isPreparingRollover = false;
	}

	function handleEdit() {
		goto(resolve(`certificate-authorities/${data!.id}/edit`));
	}

	function handleCertificateFileChange(
		e: Event & { currentTarget: HTMLInputElement }
	) {
		const files = e.currentTarget.files;
		certificateFile = files && files.length > 0 ? files[0] : null;
	}

	function handleChainFileChange(
		e: Event & { currentTarget: HTMLInputElement }
	) {
		const files = e.currentTarget.files;
		chainFile = files && files.length > 0 ? files[0] : null;
	}
</script>

{#if view}
	<ActionsMenu
		items={[
			...(auth.can(Resource.CERTIFICATE_AUTHORITY, Action.CREATE)
				? [
						{ label: 'Create', href: 'certificate-authorities/create' },
						{
							label: 'Import External CA',
							href: 'certificate-authorities/import-external'
						},
						{
							label: 'Import',
							onclick: () => goto(resolve('certificate-authorities/import'))
						}
					]
				: []),
			...(canSnapshot
				? [
						{
							label: 'Snapshot All',
							onclick: () => {
								snapshotScoped = false;
								snapshotOpen = true;
							}
						}
					]
				: [])
		]}
	/>
	<SnapshotActions
		bind:open={snapshotOpen}
		bind:scoped={snapshotScoped}
		{...view}
		resource={Resource.CERTIFICATE_AUTHORITY}
		label="Certificate Authorities"
	/>
{:else if data}
	<DropdownMenu.Root>
		<DropdownMenu.Trigger>
			{#snippet child({ props })}
				<Button
					{...props}
					variant="ghost"
					size="icon"
					class="relative -my-2 size-6 h-6 min-h-0 w-6 min-w-0 p-0"
				>
					<span class="sr-only">Open menu</span>
					<EllipsisIcon class="size-4" />
				</Button>
			{/snippet}
		</DropdownMenu.Trigger>
		<DropdownMenu.Content align="end" class="w-56">
			{#if canUpdate}
				<DropdownMenu.Item onclick={handleEdit}>
					<SquarePen class="mr-2 size-4" />
					Edit CA
				</DropdownMenu.Item>
			{/if}
			{#if canRead || canUpdate}
				<DropdownMenu.Separator />
				{#if canRead}
					<DropdownMenu.Item
						onclick={() => csrMutation.mutate({ id: data.id })}
						disabled={csrMutation.isPending}
					>
						<DownloadIcon class="mr-2 size-4" />
						{csrMutation.isPending ? 'Generating CSR...' : 'Download CSR'}
					</DropdownMenu.Item>
				{/if}
				{#if canUpdate}
					<DropdownMenu.Item onclick={() => (showImportDialog = true)}>
						<UploadIcon class="mr-2 size-4" />
						Import Certificate
					</DropdownMenu.Item>
					<DropdownMenu.Item
						onclick={() =>
							renewMutation.mutate({
								id: data.id,
								createLinkCertificate: false
							})}
						disabled={renewMutation.isPending}
					>
						<RefreshCwIcon class="mr-2 size-4" />
						{renewMutation.isPending ? 'Renewing...' : 'Renew CA'}
					</DropdownMenu.Item>
				{/if}
			{/if}
			{#if canUpdate}
				<DropdownMenu.Separator />
				<DropdownMenu.Item
					onclick={() => activateMutation.mutate({ id: data.id })}
					disabled={activateMutation.isPending}
				>
					<PowerIcon class="mr-2 size-4" />
					{activateMutation.isPending ? 'Activating...' : 'Activate CA'}
				</DropdownMenu.Item>
				<DropdownMenu.Item
					onclick={() => deactivateMutation.mutate({ id: data.id })}
					disabled={deactivateMutation.isPending}
				>
					<PowerOffIcon class="mr-2 size-4" />
					{deactivateMutation.isPending ? 'Deactivating...' : 'Deactivate CA'}
				</DropdownMenu.Item>
				<DropdownMenu.Separator />
				<DropdownMenu.Item onclick={() => (showPrepareRolloverDialog = true)}>
					<RefreshCwIcon class="mr-2 size-4" />
					Prepare Rollover
				</DropdownMenu.Item>
				<DropdownMenu.Item
					onclick={() => activateRolloverMutation.mutate({ id: data.id })}
					disabled={activateRolloverMutation.isPending}
				>
					<PowerIcon class="mr-2 size-4" />
					{activateRolloverMutation.isPending
						? 'Activating...'
						: 'Activate Rollover'}
				</DropdownMenu.Item>
				<DropdownMenu.Item
					onclick={() => cancelRolloverMutation.mutate({ id: data.id })}
					disabled={cancelRolloverMutation.isPending}
				>
					<FileXIcon class="mr-2 size-4" />
					{cancelRolloverMutation.isPending
						? 'Cancelling...'
						: 'Cancel Rollover'}
				</DropdownMenu.Item>
			{/if}
			{#if canRevoke || canRead}
				<DropdownMenu.Separator />
				{#if canRevoke}
					<DropdownMenu.Item
						onclick={() => crlMutation.mutate({ id: data.id, isDelta: false })}
						disabled={crlMutation.isPending}
					>
						<FileXIcon class="mr-2 size-4" />
						{crlMutation.isPending ? 'Creating...' : 'Create CRL'}
					</DropdownMenu.Item>
				{/if}
				{#if canRead}
					<DropdownMenu.Item
						onclick={() => getCurrentCrlsMutation.mutate({ id: data.id })}
						disabled={getCurrentCrlsMutation.isPending}
					>
						<DownloadIcon class="mr-2 size-4" />
						{getCurrentCrlsMutation.isPending ? 'Fetching...' : 'Current CRLs'}
					</DropdownMenu.Item>
				{/if}
			{/if}
			{#if canRevoke || canDelete}
				<DropdownMenu.Separator />
				{#if canRevoke}
					<DropdownMenu.Item onclick={() => (showRevokeDialog = true)}
						><ShieldAlertIcon class="mr-2 size-4" />Revoke CA</DropdownMenu.Item
					>
				{/if}
				{#if canDelete}
					<DropdownMenu.Item
						onclick={() => deleteMutation.mutate({ id: data.id })}
						disabled={deleteMutation.isPending}
					>
						<Trash2Icon class="mr-2 size-4" />
						{deleteMutation.isPending ? 'Deleting...' : 'Delete CA'}
					</DropdownMenu.Item>
				{/if}
			{/if}
		</DropdownMenu.Content>
	</DropdownMenu.Root>

	<!-- Import Certificate Dialog -->
	<Dialog.Root bind:open={showImportDialog}>
		<Dialog.Content class="sm:max-w-106.25">
			<Dialog.Header>
				<Dialog.Title>Import CA Certificate</Dialog.Title>
				<Dialog.Description>
					Upload the certificate chain for CA "{data.name}".
				</Dialog.Description>
			</Dialog.Header>
			<div class="grid gap-4 py-4">
				<div class="grid gap-2">
					<Label for="ca-certificate">CA Certificate *</Label>
					<Input
						id="ca-certificate"
						type="file"
						accept=".pem,.crt,.cer,.der"
						onchange={handleCertificateFileChange}
					/>
				</div>
				<div class="grid gap-2">
					<Label for="ca-chain">Certificate Chain — Optional</Label>
					<Input
						id="ca-chain"
						type="file"
						accept=".pem,.crt,.cer,.der,.p7b,.p7c"
						onchange={handleChainFileChange}
					/>
				</div>
				<div class="flex items-center gap-2">
					<Checkbox
						bind:checked={createLinkCertificate}
						id="create-link-cert"
					/>
					<Label for="create-link-cert" class="text-sm font-normal">
						Create link certificate
					</Label>
				</div>
			</div>
			<Dialog.Footer>
				<Button variant="outline" onclick={closeImportDialog}>Cancel</Button>
				<Button
					onclick={handleImportCertificate}
					disabled={!certificateFile ||
						isImporting ||
						importCertificateMutation.isPending}
				>
					{isImporting || importCertificateMutation.isPending
						? 'Importing...'
						: 'Import Certificate'}
				</Button>
			</Dialog.Footer>
		</Dialog.Content>
	</Dialog.Root>

	<!-- Revoke Dialog -->
	<Dialog.Root bind:open={showRevokeDialog}>
		<Dialog.Content class="sm:max-w-106.25">
			<Dialog.Header>
				<Dialog.Title>Revoke Certificate Authority</Dialog.Title>
				<Dialog.Description>
					This is irreversible. Provide a reason for revoking "{data.name}".
				</Dialog.Description>
			</Dialog.Header>
			<div class="grid gap-4 py-4">
				<div class="grid gap-2">
					<Label for="revoke-reason">Reason *</Label>
					<Textarea
						id="revoke-reason"
						bind:value={revokeReason}
						placeholder="e.g. Key compromise, superseded, cessation of operation"
					/>
				</div>
				<div class="flex items-center gap-2">
					<Checkbox
						bind:checked={revokeIssuedCertificates}
						id="revoke-issued"
					/>
					<Label for="revoke-issued" class="text-sm font-normal">
						Also revoke issued certificates
					</Label>
				</div>
			</div>
			<Dialog.Footer>
				<Button variant="outline" onclick={closeRevokeDialog}>Cancel</Button>
				<Button
					variant="destructive"
					onclick={handleRevoke}
					disabled={!revokeReason.trim() ||
						isRevoking ||
						revokeMutation.isPending}
				>
					{isRevoking || revokeMutation.isPending ? 'Revoking...' : 'Revoke CA'}
				</Button>
			</Dialog.Footer>
		</Dialog.Content>
	</Dialog.Root>

	<!-- Prepare Rollover Dialog -->
	<Dialog.Root bind:open={showPrepareRolloverDialog}>
		<Dialog.Content class="sm:max-w-106.25">
			<Dialog.Header>
				<Dialog.Title>Prepare Rollover</Dialog.Title>
				<Dialog.Description>
					Stage a new key for CA "{data.name}".
				</Dialog.Description>
			</Dialog.Header>
			<div class="grid gap-4 py-4">
				<div class="grid gap-2">
					<Label for="rollover-key">New Key ID *</Label>
					<Input
						id="rollover-key"
						bind:value={rolloverKeyId}
						placeholder="UUID of the new key"
					/>
				</div>
				<div class="grid gap-2">
					<Label for="rollover-alt-key">Alternative Key ID — Optional</Label>
					<Input
						id="rollover-alt-key"
						bind:value={rolloverAlternativeKeyId}
						placeholder="UUID of the alternative new key"
					/>
				</div>
				<div class="flex items-center gap-2">
					<Checkbox
						bind:checked={rolloverCreateLink}
						id="rollover-create-link"
					/>
					<Label for="rollover-create-link" class="text-sm font-normal">
						Create link certificate
					</Label>
				</div>
			</div>
			<Dialog.Footer>
				<Button variant="outline" onclick={closePrepareRolloverDialog}
					>Cancel</Button
				>

				<Button
					onclick={handlePrepareRollover}
					disabled={!rolloverKeyId.trim() ||
						isPreparingRollover ||
						prepareRolloverMutation.isPending}
				>
					{isPreparingRollover || prepareRolloverMutation.isPending
						? 'Preparing...'
						: 'Prepare Rollover'}
				</Button>
			</Dialog.Footer>
		</Dialog.Content>
	</Dialog.Root>
{/if}
