<script lang="ts">
	import { CircleX, Copy, EllipsisIcon, SquarePen } from '@lucide/svelte';
	import { toast } from 'svelte-sonner';

	import { Button } from '#lib/components/shadcn/ui/button';
	import * as DropdownMenu from '#lib/components/shadcn/ui/dropdown-menu';
	import ActionsMenu from '#lib/components/table/ActionsMenu.svelte';
	import SnapshotActions from '#lib/components/table/SnapshotActions.svelte';
	import { createMutation, useQueryClient } from '#lib/pki-query';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import type { TableView } from '#lib/types/components/table.svelte';
	import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';
	import type { CertificateProfile } from '#proto/otpki/common/core/certificate_profile/v1/certificate_profile_pb';
	import { deleteCertificateProfile } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile-CertificateProfileService_connectquery';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';

	let {
		data,
		view,
		snapshotSelected = $bindable()
	}: {
		data?: CertificateProfile;
		view?: TableView;
		snapshotSelected?: (() => void) | undefined;
	} = $props();

	const auth = getAuthContext();
	const queryClient = useQueryClient();

	const canSnapshot = $derived(
		auth.can(Resource.CERTIFICATE_PROFILE, Action.READ) ||
			auth.can(Resource.CERTIFICATE_PROFILE, Action.CREATE)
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

	const deleteMutation = createMutation(deleteCertificateProfile, {
		onSuccess: () => {
			toast.success('Profile deleted', {
				description: 'The Profile has been successfully deleted.'
			});
			// Invalidate queries to refresh the table data
			queryClient.invalidateQueries({
				predicate: (query) => {
					if (query.queryKey.length !== 2) return false;
					const queryData = query.queryKey[1] as { [key: string]: unknown };

					return (
						query.queryKey[0] === 'connect-query' &&
						queryData['methodName'] === 'GetCertificateProfileList'
					);
				}
			});
		},
		onError: (error) => {
			toast.error('Deletion failed', {
				description: `Failed to delete Profile: ${error.message}`
			});
		}
	});

	const handleDelete = () => {
		deleteMutation.mutate({
			id: data!.id
		});
	};

	const handleEdit = () => {
		goto(resolve(`profiles/certificates/${data!.id}/edit`));
	};

	const handleClone = () => {
		goto(resolve(`profiles/certificates/create?from=${data!.id}`));
	};
</script>

{#if view}
	<ActionsMenu
		items={[
			...(auth.can(Resource.CERTIFICATE_PROFILE, Action.CREATE)
				? [{ label: 'Create', href: 'certificates/create' }]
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
		resource={Resource.CERTIFICATE_PROFILE}
		label="Certificate Profiles"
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
				<DropdownMenu.Label>Profile Actions</DropdownMenu.Label>
				<DropdownMenu.Separator />
				{#if auth.can(Resource.CERTIFICATE_PROFILE, Action.UPDATE)}
					<DropdownMenu.Item onclick={handleEdit}>
						<SquarePen class="mr-2 size-4" />
						Edit Profile
					</DropdownMenu.Item>
				{/if}
				{#if auth.can(Resource.CERTIFICATE_PROFILE, Action.CREATE)}
					<DropdownMenu.Item onclick={handleClone}>
						<Copy class="mr-2 size-4" />
						Clone Profile
					</DropdownMenu.Item>
				{/if}
				{#if auth.can(Resource.CERTIFICATE_PROFILE, Action.DELETE)}
					{#if auth.can(Resource.CERTIFICATE_PROFILE, Action.UPDATE) || auth.can(Resource.CERTIFICATE_PROFILE, Action.CREATE)}
						<DropdownMenu.Separator />
					{/if}
					<DropdownMenu.Item
						onclick={handleDelete}
						class="!hover:text-red-600 text-red-600 data-highlighted:text-red-600"
						disabled={deleteMutation.isPending}
					>
						<CircleX class="mr-2 size-4" />
						{deleteMutation.isPending ? 'Deleting...' : 'Delete Profile'}
					</DropdownMenu.Item>
				{/if}
			</DropdownMenu.Group>
		</DropdownMenu.Content>
	</DropdownMenu.Root>
{/if}
