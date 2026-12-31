<script lang="ts">
	import {
		CopyIcon,
		DownloadIcon,
		EllipsisIcon,
		ShieldOffIcon
	} from '@lucide/svelte';
	import { toast } from 'svelte-sonner';

	import RevokeAction from '#lib/components/pki/RevokeAction.svelte';
	import { Button } from '#lib/components/shadcn/ui/button';
	import * as DropdownMenu from '#lib/components/shadcn/ui/dropdown-menu';
	import SnapshotActions from '#lib/components/table/SnapshotActions.svelte';
	import { createMutation, useQueryClient } from '#lib/pki-query';
	import { type AuthState, getAuthContext } from '#lib/stores/auth.svelte';
	import type { TableView } from '#lib/types/components/table.svelte';
	import { sanitizeFilename } from '#lib/utils/formatters';
	import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';
	import { type Certificate } from '#proto/otpki/common/core/certificate/v1/certificate_pb';
	import { RevocationReasonCode } from '#proto/otpki/common/x509/v1/x509_pb';
	import { revokeCertificates } from '#proto/otpki/public/issuance/certificate/v1/certificate-CertificateService_connectquery';

	let {
		data,
		view,
		snapshotSelected = $bindable(),
		snapshotAll = $bindable()
	}: {
		data?: Certificate;
		view?: TableView;
		snapshotSelected?: (() => void) | undefined;
		snapshotAll?: (() => void) | undefined;
	} = $props();

	let showRevoke = $state(false);
	const auth: AuthState | undefined = getAuthContext();

	const canSnapshot = $derived(
		!!auth &&
			(auth.can(Resource.CERTIFICATE, Action.READ) ||
				auth.can(Resource.CERTIFICATE, Action.CREATE))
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
	$effect(() => {
		snapshotAll =
			view && canSnapshot
				? () => {
						snapshotScoped = false;
						snapshotOpen = true;
					}
				: undefined;
	});

	const handleCopySerial = () => {
		if (!data?.serialDisplay) return;

		navigator.clipboard.writeText(data.serialDisplay);

		toast.success('Copied to clipboard', {
			description: 'Serial number copied to clipboard.'
		});
	};

	const queryClient = useQueryClient();

	const downloadCertificate = async (format: 'PEM' | 'DER') => {
		try {
			if (!data?.certificateChain.length) {
				throw new Error('Certificate data is not available');
			}

			const certData = data.certificateChain[0].data;
			if (!certData?.length) {
				throw new Error('Certificate data is not available');
			}

			const safeFileName = sanitizeFilename(
				data.subjectDisplay || data.displayName || 'certificate'
			);

			let content: string | Uint8Array;
			let filename: string;
			if (format === 'PEM') {
				const base64 = btoa(String.fromCharCode(...certData));
				content = `-----BEGIN CERTIFICATE-----\n${base64.match(/.{1,64}/g)?.join('\n')}\n-----END CERTIFICATE-----`;
				filename = `${safeFileName}.pem`;
			} else {
				content = certData;
				filename = `${safeFileName}.der`;
			}

			const blob = new Blob(
				[
					content instanceof Uint8Array
						? new Uint8Array(content)
						: new TextEncoder().encode(content)
				],
				{ type: 'application/octet-stream' }
			);
			const url = URL.createObjectURL(blob);
			const a = document.createElement('a');
			a.href = url;
			a.download = filename;
			document.body.appendChild(a);
			a.click();
			document.body.removeChild(a);
			URL.revokeObjectURL(url);

			toast.success('Download successful', {
				description: `Certificate downloaded as ${filename}`
			});
		} catch (error) {
			console.error('Error downloading certificate:', error);
			toast.error('Download failed', {
				description: 'Failed to download certificate'
			});
		}
	};

	const revokeMutation = createMutation(revokeCertificates, {
		onSuccess: (result) => {
			if (result.workItemIds.length) {
				toast.info('Revocation pending approval', {
					description: `Track work item ${result.workItemIds.join(', ')} on the Dashboard.`
				});
				return;
			}
			toast.success('Certificate revoked');
			queryClient.invalidateQueries({
				predicate: (query) => {
					if (query.queryKey.length !== 2) return false;
					const queryData = query.queryKey[1] as Record<string, unknown>;
					return (
						query.queryKey[0] === 'connect-query' &&
						queryData['methodName'] === 'GetCertificateList'
					);
				}
			});
		},
		onError: (error) => {
			toast.error('Revocation failed', {
				description: `Failed to revoke certificate: ${error instanceof Error ? error.message : 'Unknown error'}`
			});
		}
	});

	const openRevokeDialog = () => {
		showRevoke = true;
	};

	const closeRevokeDialog = () => {
		showRevoke = false;
	};

	const handleRevoke = async (reasonCode: RevocationReasonCode) => {
		try {
			if (!data) {
				throw new Error('Certificate data is not available');
			}

			revokeMutation.mutate({
				certificateIds: [data.id],
				revocationReasonCode: String(reasonCode)
			});
			showRevoke = false;
		} catch (error) {
			toast.error('Cannot revoke certificate', {
				description:
					error instanceof Error
						? error.message
						: 'Certificate data is not available.'
			});
		}
	};
</script>

{#if view}
	<SnapshotActions
		bind:open={snapshotOpen}
		bind:scoped={snapshotScoped}
		{...view}
		resource={Resource.CERTIFICATE}
		label="Certificates"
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
		<DropdownMenu.Content align="end">
			<DropdownMenu.Group>
				<DropdownMenu.Label>Certificate Actions</DropdownMenu.Label>
				<DropdownMenu.Item onclick={handleCopySerial}>
					<CopyIcon class="mr-2 size-4" />
					Copy Serial Number
				</DropdownMenu.Item>
			</DropdownMenu.Group>

			<DropdownMenu.Separator />

			<DropdownMenu.Sub>
				<DropdownMenu.SubTrigger>
					<DownloadIcon class="mr-2 size-4" />
					Download Certificate
				</DropdownMenu.SubTrigger>
				<DropdownMenu.SubContent>
					<DropdownMenu.Item onclick={() => downloadCertificate('PEM')}
						>PEM Format (.pem)</DropdownMenu.Item
					>
					<DropdownMenu.Item onclick={() => downloadCertificate('DER')}
						>DER Format (.crt)</DropdownMenu.Item
					>
				</DropdownMenu.SubContent>
			</DropdownMenu.Sub>

			{#if auth?.can(Resource.CERTIFICATE, Action.REVOKE)}
				<DropdownMenu.Separator />

				<DropdownMenu.Item
					onclick={openRevokeDialog}
					class="!hover:text-red-600 text-red-600 data-highlighted:text-red-600"
				>
					<ShieldOffIcon class="mr-2 size-4" />
					Revoke Certificate
				</DropdownMenu.Item>
			{/if}
		</DropdownMenu.Content>
	</DropdownMenu.Root>

	<RevokeAction
		bind:open={showRevoke}
		onConfirm={handleRevoke}
		onCancel={closeRevokeDialog}
		isPending={revokeMutation.isPending}
	/>
{/if}
