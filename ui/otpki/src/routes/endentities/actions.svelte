<script lang="ts">
	import {
		CircleX,
		Copy,
		EllipsisIcon,
		KeyRound,
		KeySquare,
		RotateCcw,
		ShieldOffIcon,
		SquarePen
	} from '@lucide/svelte';
	import { toast } from 'svelte-sonner';

	import KeyRecoveryDataDialog from '#lib/components/pki/KeyRecoveryDataDialog.svelte';
	import RevokeAction from '#lib/components/pki/RevokeAction.svelte';
	import { Button } from '#lib/components/shadcn/ui/button';
	import * as DropdownMenu from '#lib/components/shadcn/ui/dropdown-menu';
	import ActionsMenu from '#lib/components/table/ActionsMenu.svelte';
	import SnapshotActions from '#lib/components/table/SnapshotActions.svelte';
	import { createMutation, useQueryClient } from '#lib/pki-query';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import type { TableView } from '#lib/types/components/table.svelte';
	import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';
	import {
		type EndEntity,
		EndEntityStatus
	} from '#proto/otpki/common/core/end_entity/v1/end_entity_pb';
	import { RevocationReasonCode } from '#proto/otpki/common/x509/v1/x509_pb';
	import {
		deleteEndEntity,
		markEndEntityForKeyRecovery,
		revokeEndEntity,
		unmarkEndEntityForKeyRecovery,
		updateEndEntity
	} from '#proto/otpki/public/issuance/end_entity/v1/end_entity-EndEntityService_connectquery';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';

	let {
		data,
		view,

		snapshotSelected = $bindable()
	}: {
		data?: EndEntity;
		view?: TableView;
		snapshotSelected?: (() => void) | undefined;
	} = $props();

	let showRevoke = $state(false);
	let showRecoveryData = $state(false);

	const auth = getAuthContext();
	const queryClient = useQueryClient();
	const endEntity = $derived(data);
	const canRead = $derived(auth.can(Resource.END_ENTITY, Action.READ));
	const canCreate = $derived(auth.can(Resource.END_ENTITY, Action.CREATE));
	const canUpdate = $derived(auth.can(Resource.END_ENTITY, Action.UPDATE));
	const canRevoke = $derived(auth.can(Resource.END_ENTITY, Action.REVOKE));
	const canDelete = $derived(auth.can(Resource.END_ENTITY, Action.DELETE));
	const canSnapshot = $derived(canRead || canCreate);
	const canSetStatusToNew = $derived(
		endEntity?.status === EndEntityStatus.GENERATED &&
			auth.can(Resource.END_ENTITY, Action.UPDATE)
	);
	const canMarkForKeyRecovery = $derived(
		!!endEntity?.keyRecoverable &&
			endEntity.status !== EndEntityStatus.KEY_RECOVERY &&
			endEntity.status !== EndEntityStatus.REVOKED &&
			auth.can(Resource.END_ENTITY, Action.UPDATE)
	);
	const canUnmarkKeyRecovery = $derived(
		endEntity?.status === EndEntityStatus.KEY_RECOVERY &&
			auth.can(Resource.END_ENTITY, Action.UPDATE)
	);

	function invalidateEndEntityQueries() {
		queryClient.invalidateQueries({
			predicate: (query) => {
				if (query.queryKey.length !== 2) return false;
				const queryData = query.queryKey[1] as { [key: string]: unknown };

				return (
					query.queryKey[0] === 'connect-query' &&
					(queryData['methodName'] === 'GetEndEntityList' ||
						queryData['methodName'] === 'GetEndEntity')
				);
			}
		});
	}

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

	const deleteMutation = createMutation(deleteEndEntity, {
		onSuccess: () => {
			toast.success('End Entity deleted', {
				description: 'The End Entity has been successfully deleted.'
			});
			invalidateEndEntityQueries();
		},
		onError: (error) => {
			toast.error('Deletion failed', {
				description: `Failed to delete End Entity: ${error.message}`
			});
		}
	});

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

	// Revoke end entity mutation
	const revokeMutation = createMutation(revokeEndEntity, {
		onSuccess: (result) => {
			if (result?.workItemId) {
				toast.info('Revocation queued as a work item', {
					description: `Work item ${result.workItemId} requires approval.`
				});
				invalidateWorkItems();
			} else {
				toast.success('End Entity revoked', {
					description: 'The End Entity has been successfully revoked.'
				});
			}
			invalidateEndEntityQueries();
		},
		onError: (error) => {
			toast.error('Revocation failed', {
				description: `Failed to revoke End Entity: ${error.message}`
			});
		}
	});

	const markKeyRecoveryMutation = createMutation(markEndEntityForKeyRecovery, {
		onSuccess: (result) => {
			if (result?.workItemId) {
				toast.info('Key recovery mark sent for approval', {
					description: `Work item ${result.workItemId} must be approved before the end entity is marked for key recovery.`
				});
				invalidateWorkItems();
			} else {
				toast.success('Marked for key recovery', {
					description:
						'The end entity can now claim archived keys during enrollment.'
				});
			}
			invalidateEndEntityQueries();
		},
		onError: (error) => {
			toast.error('Could not mark for key recovery', {
				description: error.message
			});
		}
	});

	const unmarkKeyRecoveryMutation = createMutation(
		unmarkEndEntityForKeyRecovery,
		{
			onSuccess: (result) => {
				if (result?.workItemId) {
					toast.info('Key recovery unmark sent for approval', {
						description: `Work item ${result.workItemId} must be approved before the end entity returns to NEW.`
					});
					invalidateWorkItems();
				} else {
					toast.success('Key recovery cleared', {
						description: 'The end entity is no longer marked for key recovery.'
					});
				}
				invalidateEndEntityQueries();
			},
			onError: (error) => {
				toast.error('Could not clear key recovery', {
					description: error.message
				});
			}
		}
	);

	const setStatusToNewMutation = createMutation(updateEndEntity, {
		onSuccess: (result) => {
			if (result?.workItemId) {
				toast.info('Status update sent for approval', {
					description: `Work item ${result.workItemId} must be approved before the status resets to NEW. Track it under Tasks.`
				});
				invalidateWorkItems();
			} else {
				toast.success('Status updated', {
					description:
						'The End Entity status has been reset to NEW and may enroll again.'
				});
			}
			invalidateEndEntityQueries();
		},
		onError: (error) => {
			toast.error('Could not update status', {
				description: `Failed to update End Entity: ${error.message}`
			});
		}
	});

	const handleRevoke = async (reasonCode: RevocationReasonCode) => {
		try {
			revokeMutation.mutate({
				endEntityId: data!.id,
				revocationReasonCode: String(reasonCode)
			});
			showRevoke = false;
		} catch (error) {
			toast.error('Cannot revoke End Entity', {
				description:
					error instanceof Error
						? error.message
						: 'End Entity data is not available.'
			});
		}
	};

	const openRevokeDialog = () => {
		showRevoke = true;
	};

	const closeRevokeDialog = () => {
		showRevoke = false;
	};

	const handleDelete = () => {
		deleteMutation.mutate({
			id: data!.id
		});
	};

	const handleSetStatusToNew = () => {
		setStatusToNewMutation.mutate({
			endEntity: {
				id: data!.id,
				status: EndEntityStatus.NEW
			},
			updateMask: {
				paths: ['status']
			}
		});
	};

	const handleMarkForKeyRecovery = () => {
		markKeyRecoveryMutation.mutate({ endEntityId: data!.id });
	};

	const handleUnmarkKeyRecovery = () => {
		unmarkKeyRecoveryMutation.mutate({ endEntityId: data!.id });
	};

	const handleEdit = () => {
		goto(resolve(`endentities/${data!.id}/edit`));
	};

	const handleClone = () => {
		goto(resolve(`endentities/create?from=${data!.id}`));
	};
</script>

{#if view}
	<ActionsMenu
		items={[
			...(auth.can(Resource.END_ENTITY, Action.CREATE)
				? [{ label: 'Create', href: 'endentities/create' }]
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
		resource={Resource.END_ENTITY}
		label="End Entities"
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
				<DropdownMenu.Label>End Entity Actions</DropdownMenu.Label>
				<DropdownMenu.Separator />
				{#if canUpdate}
					<DropdownMenu.Item onclick={handleEdit}>
						<SquarePen class="mr-2 size-4" />
						Edit End Entity
					</DropdownMenu.Item>
				{/if}
				{#if canCreate}
					<DropdownMenu.Item onclick={handleClone}>
						<Copy class="mr-2 size-4" />
						Clone End Entity
					</DropdownMenu.Item>
				{/if}
				{#if canSetStatusToNew || setStatusToNewMutation.isPending}
					<DropdownMenu.Item
						onclick={handleSetStatusToNew}
						disabled={!canSetStatusToNew || setStatusToNewMutation.isPending}
					>
						<RotateCcw class="mr-2 size-4" />
						{setStatusToNewMutation.isPending
							? 'Updating Status...'
							: 'Set Status to NEW'}
					</DropdownMenu.Item>
				{/if}
				{#if canMarkForKeyRecovery || canUnmarkKeyRecovery}
					<DropdownMenu.Separator />
					{#if canMarkForKeyRecovery}
						<DropdownMenu.Item
							onclick={handleMarkForKeyRecovery}
							disabled={markKeyRecoveryMutation.isPending}
						>
							<KeyRound class="mr-2 size-4" />
							{markKeyRecoveryMutation.isPending
								? 'Marking...'
								: 'Mark for Key Recovery'}
						</DropdownMenu.Item>
					{/if}
					{#if canUnmarkKeyRecovery}
						<DropdownMenu.Item
							onclick={handleUnmarkKeyRecovery}
							disabled={unmarkKeyRecoveryMutation.isPending}
						>
							<KeyRound class="mr-2 size-4" />
							{unmarkKeyRecoveryMutation.isPending
								? 'Clearing...'
								: 'Clear Key Recovery'}
						</DropdownMenu.Item>
					{/if}
				{/if}
				{#if canRead}
					{#if !(canMarkForKeyRecovery || canUnmarkKeyRecovery)}
						<DropdownMenu.Separator />
					{/if}

					<DropdownMenu.Item onclick={() => (showRecoveryData = true)}
						><KeySquare class="mr-2 size-4" />Recovery Keys</DropdownMenu.Item
					>
				{/if}
				{#if canRevoke}
					<DropdownMenu.Separator />
					<DropdownMenu.Item
						onclick={openRevokeDialog}
						class="!hover:text-red-600 text-red-600 data-highlighted:text-red-600"
					>
						<ShieldOffIcon class="mr-2 size-4" />
						Revoke End Entity
					</DropdownMenu.Item>
				{/if}
				{#if canDelete}
					<DropdownMenu.Separator />
					<DropdownMenu.Item
						onclick={handleDelete}
						class="!hover:text-red-600 text-red-600 data-highlighted:text-red-600"
						disabled={deleteMutation.isPending}
					>
						<CircleX class="mr-2 size-4" />
						{deleteMutation.isPending ? 'Deleting...' : 'Delete End Entity'}
					</DropdownMenu.Item>
				{/if}
			</DropdownMenu.Group>
		</DropdownMenu.Content>
	</DropdownMenu.Root>

	<RevokeAction
		bind:open={showRevoke}
		onConfirm={handleRevoke}
		onCancel={closeRevokeDialog}
		isPending={revokeMutation.isPending}
		title="Revoke End Entity"
		description="Select a reason for revoking this End Entity. This action cannot be undone."
		confirmButtonText="Revoke End Entity"
	/>

	{#if endEntity?.id}
		<KeyRecoveryDataDialog
			bind:open={showRecoveryData}
			endEntityId={endEntity.id}
		/>
	{/if}
{/if}
