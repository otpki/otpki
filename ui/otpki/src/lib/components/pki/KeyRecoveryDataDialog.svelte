<script lang="ts">
	import { ConnectError } from '@connectrpc/connect';
	import { Trash2 } from '@lucide/svelte';
	import { toast } from 'svelte-sonner';

	import { Button } from '#lib/components/shadcn/ui/button';
	import * as Dialog from '#lib/components/shadcn/ui/dialog';
	import {
		createMutation,
		createQuery,
		skipToken,
		useQueryClient
	} from '#lib/pki-query';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import { formatDate } from '#lib/utils/formatters';
	import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';
	import { KeyType } from '#proto/otpki/common/core/key/v1/key_pb';
	import {
		deleteEndEntityKeyRecoveryData,
		getEndEntityKeyRecoveryDataList
	} from '#proto/otpki/public/issuance/end_entity/v1/end_entity-EndEntityService_connectquery';

	interface Props {
		open: boolean;
		endEntityId: string;
	}

	let { open = $bindable(false), endEntityId }: Props = $props();

	const auth = getAuthContext();
	const canDelete = $derived(auth.can(Resource.END_ENTITY, Action.DELETE));
	const queryClient = useQueryClient();

	const listQuery = createQuery(
		getEndEntityKeyRecoveryDataList,
		() => (open && endEntityId ? { endEntityId } : skipToken),
		{ retry: false, staleTime: 0, gcTime: 0 }
	);

	const recoveryData = $derived(listQuery.data?.data ?? []);

	const deleteMutation = createMutation(deleteEndEntityKeyRecoveryData, {
		onSuccess: () => {
			toast.success('Recovery key deleted', {
				description: 'The archived key material has been deleted.'
			});
			queryClient.invalidateQueries({
				predicate: (query) => {
					const queryData = query.queryKey[1] as Record<string, string>;
					return (
						query.queryKey[0] === 'connect-query' &&
						queryData?.['methodName'] === 'GetEndEntityKeyRecoveryDataList'
					);
				}
			});
		},
		onError: (error: Error) => {
			toast.error('Deletion failed', {
				description: `Failed to delete recovery key: ${error.message}`
			});
		}
	});

	function keyTypeName(keyType: KeyType | undefined): string {
		const raw = KeyType[keyType ?? 0] ?? 'UNSPECIFIED';
		return raw
			.replace(/^KEY_TYPE_/, '')
			.toLowerCase()
			.replace(/_/g, ' ')
			.replace(/\b\w/g, (c) => c.toUpperCase());
	}
</script>

<Dialog.Root bind:open>
	<Dialog.Content class="max-w-2xl">
		<Dialog.Header>
			<Dialog.Title>Archived Recovery Keys</Dialog.Title>
			<Dialog.Description>
				Private key material archived for this end entity. Key bytes are never
				shown here; keys are delivered through key recovery during enrollment.
			</Dialog.Description>
		</Dialog.Header>

		{#if listQuery.isPending}
			<div class="py-6 text-center text-sm text-muted-foreground">
				Loading archived keys…
			</div>
		{:else if listQuery.error}
			<div class="py-6 text-center text-sm text-red-600">
				{listQuery.error instanceof ConnectError
					? listQuery.error.message
					: String(listQuery.error)}
			</div>
		{:else if recoveryData.length === 0}
			<div class="py-6 text-center text-sm text-muted-foreground">
				No archived keys for this end entity.
			</div>
		{:else}
			<div class="divide-y rounded-md border">
				{#each recoveryData as item (item.id)}
					<div class="flex items-center justify-between gap-4 px-3 py-2">
						<div class="min-w-0">
							<div class="truncate font-mono text-xs">{item.id}</div>
							<div class="text-xs text-muted-foreground">
								{keyTypeName(item.keyType)}
								{#if item.certificateId}
									· certificate {item.certificateId}
								{/if}
								{#if item.createdAt}
									· archived {formatDate(item.createdAt)}
								{/if}
							</div>
						</div>
						{#if canDelete}
							<Button
								variant="ghost"
								size="icon"
								class="text-red-600 data-highlighted:text-red-600"
								disabled={deleteMutation.isPending}
								onclick={() =>
									deleteMutation.mutate({
										endEntityId,
										id: item.id
									})}
							>
								<Trash2 class="size-4" />
								<span class="sr-only">Delete recovery key</span>
							</Button>
						{/if}
					</div>
				{/each}
			</div>
		{/if}

		<Dialog.Footer>
			<Button variant="outline" onclick={() => (open = false)}>Close</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
