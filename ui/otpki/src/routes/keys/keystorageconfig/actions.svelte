<script lang="ts">
	import type { MessageInitShape } from '@bufbuild/protobuf';
	import {
		CircleX,
		Copy,
		EllipsisIcon,
		Plus,
		Power,
		PowerOff,
		SquarePen,
		X
	} from '@lucide/svelte';
	import { toast } from 'svelte-sonner';

	import DurationField from '#lib/components/form/DurationField.svelte';
	import SecretField from '#lib/components/form/SecretField.svelte';
	import {
		AlertDialog,
		AlertDialogAction,
		AlertDialogCancel,
		AlertDialogContent,
		AlertDialogDescription,
		AlertDialogFooter,
		AlertDialogHeader,
		AlertDialogTitle
	} from '#lib/components/shadcn/ui/alert-dialog';
	import { Button } from '#lib/components/shadcn/ui/button';
	import * as DropdownMenu from '#lib/components/shadcn/ui/dropdown-menu';
	import { Label } from '#lib/components/shadcn/ui/label';
	import * as Tabs from '#lib/components/shadcn/ui/tabs';
	import SnapshotActions from '#lib/components/table/SnapshotActions.svelte';
	import { createMutation, useQueryClient } from '#lib/pki-query';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import type { TableView } from '#lib/types/components/table.svelte';
	import { activationInputSchema } from '#lib/types/schemas/keyStorageConfigActionSchema';
	import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';
	import type { KeyStorageConfig } from '#proto/otpki/common/core/key_storage_config/v1/key_storage_config_pb';
	import { ActivateKeyStorageConfigRequestSchema } from '#proto/otpki/public/issuance/key_storage_config/v1/key_storage_config_pb';
	import {
		activateKeyStorageConfig,
		deactivateKeyStorageConfig,
		deleteKeyStorageConfig
	} from '#proto/otpki/public/issuance/key_storage_config/v1/key_storage_config-KeyStorageConfigService_connectquery';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';

	let {
		data,
		view,
		snapshotSelected = $bindable(),
		snapshotAll = $bindable()
	}: {
		data?: KeyStorageConfig;
		view?: TableView;
		snapshotSelected?: (() => void) | undefined;
		snapshotAll?: (() => void) | undefined;
	} = $props();

	const auth = getAuthContext();
	const queryClient = useQueryClient();

	const canSnapshot = $derived(
		auth.can(Resource.KEY_STORAGE_CONFIG, Action.READ) ||
			auth.can(Resource.KEY_STORAGE_CONFIG, Action.CREATE)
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

	let showActivationDialog = $state(false);
	let showDeactivateDialog = $state(false);
	let showDeleteDialog = $state(false);

	let activationCode = $state('');
	let activationSecrets = $state<string[]>(['']);
	let activationDuration = $state('');
	let activationInputMode = $state<'code' | 'secrets' | 'auto'>('code');
	let activationError = $state<string | null>(null);

	const normalizeHexShare = (value: string) =>
		value.trim().replace(/\s+/g, '').replace(/^0x/i, '');

	const updateSecretShare = (index: number, value: string) => {
		const next = [...activationSecrets];
		next[index] = value;
		activationSecrets = next;
	};

	const addSecretShare = () => {
		activationSecrets = [...activationSecrets, ''];
	};

	const removeSecretShare = (index: number) => {
		const remaining = activationSecrets.filter((_, i) => i !== index);
		activationSecrets = remaining.length > 0 ? remaining : [''];
	};

	const invalidateKeyStorageConfigQueries = () => {
		queryClient.invalidateQueries({
			predicate: (query) => {
				if (query.queryKey.length !== 2) return false;
				if (query.queryKey[0] !== 'connect-query') return false;

				const queryData = query.queryKey[1] as Record<string, unknown>;

				return (
					queryData['methodName'] === 'GetKeyStorageConfigList' ||
					queryData['methodName'] === 'GetKeyStorageConfig'
				);
			}
		});
	};

	const activateMutation = createMutation(activateKeyStorageConfig, {
		onSuccess: () => {
			showActivationDialog = false;
			activationCode = '';
			activationSecrets = [''];
			activationDuration = '';
			activationInputMode = data?.autoActivation ? 'auto' : 'code';
			activationError = null;

			toast.success('Key storage config activated', {
				description: 'The key storage config is now active.'
			});
			invalidateKeyStorageConfigQueries();
		},
		onError: (error) => {
			activationError =
				error instanceof Error ? error.message : 'Unknown error';
		}
	});

	const deactivateMutation = createMutation(deactivateKeyStorageConfig, {
		onSuccess: () => {
			showDeactivateDialog = false;

			toast.success('Key storage config deactivated', {
				description: 'The key storage config has been deactivated.'
			});
			invalidateKeyStorageConfigQueries();
		},
		onError: (error) => {
			toast.error('Deactivation failed', {
				description: `Failed to deactivate key storage config: ${error instanceof Error ? error.message : 'Unknown error'}`
			});
		}
	});

	const deleteMutation = createMutation(deleteKeyStorageConfig, {
		onSuccess: () => {
			toast.success('Key storage config deleted', {
				description: 'The key storage config has been successfully deleted.'
			});
			invalidateKeyStorageConfigQueries();
		},
		onError: (error) => {
			toast.error('Deletion failed', {
				description: `Failed to delete key storage config: ${error instanceof Error ? error.message : 'Unknown error'}`
			});
		}
	});

	const handleDelete = () => {
		if (!data) return;
		showDeleteDialog = false;
		deleteMutation.mutate({
			id: data.id
		});
	};

	const handleActivate = () => {
		if (!data) return;
		activationError = null;
		const secretShares = activationSecrets
			.map((value) => normalizeHexShare(value))
			.filter(Boolean);

		const validation = activationInputSchema.safeParse({
			activationInputMode,
			useAutoActivation: activationInputMode === 'auto',
			activationCode: activationCode.trim(),
			activationSecrets: secretShares,
			activationDuration: activationDuration.trim()
		});

		if (!validation.success) {
			toast.error('Invalid activation input', {
				description:
					validation.error.issues[0]?.message ??
					'Please review the activation values and try again.'
			});
			return;
		}

		const {
			activationInputMode: validatedInputMode,
			useAutoActivation,
			activationCode: validatedActivationCode,
			activationSecrets: validatedSecretShares,
			activationDuration: validatedActivationDuration
		} = validation.data;

		const selectedActivationCode =
			validatedInputMode === 'code' ? validatedActivationCode : '';
		const selectedSecretShares =
			validatedInputMode === 'secrets' ? validatedSecretShares : [];

		let durationSeconds: bigint | undefined;
		let durationNanos = 0;
		if (validatedActivationDuration) {
			const durationMatch =
				validatedActivationDuration.match(/^(\d+(?:\.\d+)?)s$/);
			if (!durationMatch) {
				return;
			}

			const totalSeconds = Number.parseFloat(durationMatch[1]);

			const wholeSeconds = Math.floor(totalSeconds);
			durationSeconds = BigInt(wholeSeconds);
			durationNanos = Math.round((totalSeconds - wholeSeconds) * 1_000_000_000);
		}

		const activationPayload: Record<string, unknown> = {
			keyStorageConfigId: data.id,
			useAutoActivation,
			activationCode: selectedActivationCode,
			secretShares: selectedSecretShares,
			activationDuration:
				durationSeconds === undefined
					? undefined
					: {
							seconds: durationSeconds,
							nanos: durationNanos
						}
		};

		activateMutation.mutate({
			activation: activationPayload
		} as MessageInitShape<typeof ActivateKeyStorageConfigRequestSchema>);
	};

	const handleDeactivate = () => {
		if (!data) return;
		deactivateMutation.mutate({
			keyStorageConfigId: data.id
		});
	};

	const handleEdit = () => {
		if (!data) return;
		goto(resolve(`keys/keystorageconfig/${data.id}/edit`));
	};

	const handleClone = () => {
		if (!data) return;
		goto(resolve(`keys/keystorageconfig/create?from=${data.id}`));
	};
</script>

{#if view}
	<SnapshotActions
		bind:open={snapshotOpen}
		bind:scoped={snapshotScoped}
		{...view}
		resource={Resource.KEY_STORAGE_CONFIG}
		label="Key Storage Configs"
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
				<DropdownMenu.Label>Config Actions</DropdownMenu.Label>
				<DropdownMenu.Separator />
				{#if data.enableActivation && auth.can(Resource.KEY_STORAGE_CONFIG, Action.UPDATE)}
					<DropdownMenu.Item
						onclick={() => {
							if (data.isActivated) {
								showDeactivateDialog = true;
							} else {
								activationCode = '';
								activationSecrets = [''];
								activationDuration = '';
								activationInputMode = data.autoActivation ? 'auto' : 'code';
								activationError = null;
								showActivationDialog = true;
							}
						}}
					>
						{#if data.isActivated}
							<PowerOff class="mr-2 size-4" />
							{deactivateMutation.isPending
								? 'Deactivating...'
								: 'Deactivate Config'}
						{:else}
							<Power class="mr-2 size-4" />
							{activateMutation.isPending ? 'Activating...' : 'Activate Config'}
						{/if}
					</DropdownMenu.Item>
					<DropdownMenu.Separator />
				{/if}
				{#if auth.can(Resource.KEY_STORAGE_CONFIG, Action.UPDATE)}
					<DropdownMenu.Item onclick={handleEdit}>
						<SquarePen class="mr-2 size-4" />
						Edit Config
					</DropdownMenu.Item>
				{/if}
				{#if auth.can(Resource.KEY_STORAGE_CONFIG, Action.CREATE)}
					<DropdownMenu.Item onclick={handleClone}>
						<Copy class="mr-2 size-4" />
						Clone Config
					</DropdownMenu.Item>
				{/if}
				{#if auth.can(Resource.KEY_STORAGE_CONFIG, Action.DELETE)}
					{#if auth.can(Resource.KEY_STORAGE_CONFIG, Action.UPDATE) || auth.can(Resource.KEY_STORAGE_CONFIG, Action.CREATE)}
						<DropdownMenu.Separator />
					{/if}
					<DropdownMenu.Item
						onclick={() => (showDeleteDialog = true)}
						class="!hover:text-red-600 text-red-600 data-highlighted:text-red-600"
						disabled={deleteMutation.isPending}
					>
						<CircleX class="mr-2 size-4" />
						{deleteMutation.isPending ? 'Deleting...' : 'Delete Config'}
					</DropdownMenu.Item>
				{/if}
			</DropdownMenu.Group>
		</DropdownMenu.Content>
	</DropdownMenu.Root>

	<AlertDialog open={showActivationDialog}>
		<AlertDialogContent>
			<div class="relative">
				<Button
					type="button"
					variant="ghost"
					size="icon"
					class="absolute top-0 right-0 h-8 w-8"
					onclick={() => {
						showActivationDialog = false;
						activationError = null;
					}}
				>
					<X class="h-4 w-4" />
					<span class="sr-only">Close</span>
				</Button>
				<AlertDialogHeader>
					<AlertDialogTitle>Activate Key Storage Config</AlertDialogTitle>
					<AlertDialogDescription>
						Provide an activation code or secret shares.
					</AlertDialogDescription>
				</AlertDialogHeader>

				<div class="space-y-4 py-4">
					<Tabs.Root bind:value={activationInputMode} class="w-full">
						<Tabs.List
							class={`grid w-full ${data.autoActivation ? 'grid-cols-3' : 'grid-cols-2'}`}
						>
							<Tabs.Trigger value="code">Activation Code</Tabs.Trigger>
							<Tabs.Trigger value="secrets">Secret Shares</Tabs.Trigger>
							{#if data.autoActivation}
								<Tabs.Trigger value="auto">Use Auto Activation</Tabs.Trigger>
							{/if}
						</Tabs.List>

						<Tabs.Content value="code" class="mt-3 space-y-2">
							<Label for="activation-code">Activation code</Label>
							<SecretField
								id="activation-code"
								placeholder="Enter activation code"
								bind:value={activationCode}
							/>
						</Tabs.Content>

						<Tabs.Content value="secrets" class="mt-3 space-y-2">
							<Label for="activation-secrets">Activation secret shares</Label>
							<div class="space-y-2">
								<div class="max-h-64 space-y-2 overflow-y-auto pr-1">
									{#each activationSecrets as secret, index (secret)}
										<div class="flex items-center gap-2">
											<SecretField
												class="flex-1"
												id={index === 0 ? 'activation-secrets' : undefined}
												value={secret}
												onchange={(value) =>
													updateSecretShare(index, value ?? '')}
												placeholder="Enter hex secret share"
												alwaysEditable
												prefix="0x"
											/>
											<Button
												type="button"
												variant="ghost"
												size="icon"
												class="h-9 w-9 hover:text-destructive"
												disabled={activationSecrets.length === 1}
												onclick={() => removeSecretShare(index)}
											>
												<X class="h-4 w-4" />
											</Button>
										</div>
									{/each}
								</div>

								<Button
									type="button"
									variant="outline"
									size="sm"
									class="w-full"
									onclick={addSecretShare}
								>
									<Plus class="mr-2 h-4 w-4" />
									Add secret share
								</Button>
							</div>
						</Tabs.Content>

						{#if data.autoActivation}
							<Tabs.Content value="auto" class="mt-3">
								<div
									class="rounded-md border bg-muted/20 p-3 text-sm text-muted-foreground"
								>
									Reuse the stored auto activation credential for this key
									storage config. No activation code or secret shares are
									required.
								</div>
							</Tabs.Content>
						{/if}
					</Tabs.Root>

					{#if activationError}
						<div
							class="flex items-start gap-2 rounded-md border border-destructive bg-destructive/10 p-3 text-sm text-destructive"
							role="alert"
						>
							<CircleX class="mt-0.5 h-4 w-4 shrink-0" />
							<span class="wrap-break-word">{activationError}</span>
						</div>
					{/if}

					<div class="space-y-2">
						<Label for="activation-duration">Activation duration</Label>
						<div class="-mx-4">
							<DurationField
								id="activation-duration"
								placeholder="Optional (e.g. 1h 30m)"
								bind:value={activationDuration}
								quickActions={[
									{ label: '15m', time: '15m' },
									{ label: '1h', time: '1h' },
									{ label: '8h', time: '8h' },
									{ label: '24h', time: '24h' }
								]}
							/>
						</div>
					</div>
				</div>

				<AlertDialogFooter>
					<AlertDialogAction onclick={handleActivate}>
						{activateMutation.isPending ? 'Activating...' : 'Activate'}
					</AlertDialogAction>
				</AlertDialogFooter>
			</div>
		</AlertDialogContent>
	</AlertDialog>

	<AlertDialog open={showDeactivateDialog}>
		<AlertDialogContent>
			<div class="relative space-y-4">
				<Button
					type="button"
					variant="ghost"
					size="icon"
					class="absolute top-0 right-0 h-8 w-8"
					onclick={() => (showDeactivateDialog = false)}
				>
					<X class="h-4 w-4" />
					<span class="sr-only">Close</span>
				</Button>
				<AlertDialogHeader>
					<AlertDialogTitle>Deactivate Key Storage Config</AlertDialogTitle>
					<AlertDialogDescription>
						Are you sure you want to deactivate this key storage config?
					</AlertDialogDescription>
				</AlertDialogHeader>
				<AlertDialogFooter>
					<AlertDialogCancel onclick={() => (showDeactivateDialog = false)}
						>Cancel</AlertDialogCancel
					>
					<AlertDialogAction onclick={handleDeactivate}
						>{deactivateMutation.isPending
							? 'Deactivating...'
							: 'Deactivate'}</AlertDialogAction
					>
				</AlertDialogFooter>
			</div>
		</AlertDialogContent>
	</AlertDialog>

	<AlertDialog open={showDeleteDialog}>
		<AlertDialogContent>
			<AlertDialogHeader>
				<AlertDialogTitle>Warning</AlertDialogTitle>
				<AlertDialogDescription>
					Deleting a Key Storage Config will result in the keys that use this
					configuration to be useless. Therefore, deleting this configuration
					will also result in deleting all the keys that use this configuration.
					Do you want to continue?
				</AlertDialogDescription>
			</AlertDialogHeader>
			<AlertDialogFooter>
				<AlertDialogCancel onclick={() => (showDeleteDialog = false)}
					>No</AlertDialogCancel
				>
				<AlertDialogAction onclick={handleDelete}>Yes</AlertDialogAction>
			</AlertDialogFooter>
		</AlertDialogContent>
	</AlertDialog>
{/if}
