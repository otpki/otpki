<script lang="ts">
	import { CircleX, DownloadIcon, EllipsisIcon } from '@lucide/svelte';
	import { toast } from 'svelte-sonner';

	import { Button } from '#lib/components/shadcn/ui/button';
	import * as DropdownMenu from '#lib/components/shadcn/ui/dropdown-menu';
	import ActionsMenu from '#lib/components/table/ActionsMenu.svelte';
	import SnapshotActions from '#lib/components/table/SnapshotActions.svelte';
	import { createMutation, useQueryClient } from '#lib/pki-query';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import type { TableView } from '#lib/types/components/table.svelte';
	import { sanitizeFilename } from '#lib/utils/formatters';
	import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';
	import type { Key } from '#proto/otpki/common/core/key/v1/key_pb';
	import { deleteKey } from '#proto/otpki/public/issuance/key/v1/key-KeyService_connectquery';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';

	let {
		data,
		view,
		snapshotSelected = $bindable()
	}: {
		data?: Key;
		view?: TableView;
		snapshotSelected?: (() => void) | undefined;
	} = $props();

	const auth = getAuthContext();
	const queryClient = useQueryClient();

	const canSnapshot = $derived(
		auth.can(Resource.KEY, Action.READ) || auth.can(Resource.KEY, Action.CREATE)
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

	const deleteMutation = createMutation(deleteKey, {
		onSuccess: () => {
			toast.success('Key deleted', {
				description: 'The Key has been successfully deleted.'
			});
			// Invalidate queries to refresh the table data
			queryClient.invalidateQueries({
				predicate: (query) => {
					if (query.queryKey.length !== 2) return false;
					const queryData = query.queryKey[1] as Record<string, unknown>;

					return (
						query.queryKey[0] === 'connect-query' &&
						(queryData['methodName'] === 'GetKeyList' ||
							queryData['methodName'] === 'SendKeyDriverMessage')
					);
				}
			});
		},
		onError: (error) => {
			toast.error('Deletion failed', {
				description: `Failed to delete Key: ${error instanceof Error ? error.message : 'Unknown error'}`
			});
		}
	});

	const handleDelete = () => {
		if (!data) return;
		deleteMutation.mutate({
			id: data.id
		});
	};

	const downloadPublicKeyPem = () => {
		if (!data) return;
		if (!data.publicKeyPem) {
			toast.error('Download failed', {
				description: 'No public key PEM is available for this key.'
			});
			return;
		}

		const blob = new Blob([data.publicKeyPem], {
			type: 'application/x-pem-file'
		});
		const url = URL.createObjectURL(blob);
		const a = document.createElement('a');
		a.href = url;
		a.download = `${sanitizeFilename(data.name || data.id)}_public_key.pem`;
		document.body.appendChild(a);
		a.click();
		document.body.removeChild(a);
		URL.revokeObjectURL(url);
	};
</script>

{#if view}
	<ActionsMenu
		items={[
			...(auth.can(Resource.KEY, Action.CREATE)
				? [
						{ label: 'Create', href: resolve('keys/keys/create') },
						{
							label: 'Import',
							onclick: () => goto(resolve('keys/keys/import'))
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
		resource={Resource.KEY}
		label="Keys"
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
				<DropdownMenu.Label>Key Actions</DropdownMenu.Label>
				{#if auth.can(Resource.KEY, Action.READ)}
					<DropdownMenu.Item
						onclick={downloadPublicKeyPem}
						disabled={!data.publicKeyPem}
					>
						<DownloadIcon class="mr-2 size-4" />
						Download Public Key (PEM)
					</DropdownMenu.Item>
				{/if}
				{#if auth.can(Resource.KEY, Action.DELETE)}
					<DropdownMenu.Item
						onclick={handleDelete}
						class="!hover:text-red-600 text-red-600 data-highlighted:text-red-600"
						disabled={deleteMutation.isPending}
					>
						<CircleX class="mr-2 size-4" />
						{deleteMutation.isPending ? 'Deleting...' : 'Delete Key'}
					</DropdownMenu.Item>
				{/if}
			</DropdownMenu.Group>
		</DropdownMenu.Content>
	</DropdownMenu.Root>
{/if}
