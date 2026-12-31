<script lang="ts">
	import { X } from '@lucide/svelte';
	import { toast } from 'svelte-sonner';

	import SecretField from '#lib/components/form/SecretField.svelte';
	import {
		AlertDialog,
		AlertDialogContent,
		AlertDialogDescription,
		AlertDialogFooter,
		AlertDialogHeader,
		AlertDialogTitle
	} from '#lib/components/shadcn/ui/alert-dialog';
	import Button from '#lib/components/shadcn/ui/button/button.svelte';
	import { Checkbox } from '#lib/components/shadcn/ui/checkbox';
	import { Input } from '#lib/components/shadcn/ui/input';
	import { Label } from '#lib/components/shadcn/ui/label';
	import ActionsMenu from '#lib/components/table/ActionsMenu.svelte';
	import QueryDataTable from '#lib/components/table/QueryDataTable.svelte';
	import { createMutation } from '#lib/pki-query';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type {
		ColumnOptions,
		RowDecorator
	} from '#lib/types/components/table.svelte';
	import { splitSecretFormSchema } from '#lib/types/schemas/keyStorageConfigActionSchema';
	import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';
	import {
		type KeyStorageConfig,
		KeyStorageConfigSchema
	} from '#proto/otpki/common/core/key_storage_config/v1/key_storage_config_pb';
	import { GetKeyListRequestSchema } from '#proto/otpki/public/issuance/key/v1/key_pb';
	import { getKeyList } from '#proto/otpki/public/issuance/key/v1/key-KeyService_connectquery';
	import { GetKeyStorageConfigListRequestSchema } from '#proto/otpki/public/issuance/key_storage_config/v1/key_storage_config_pb';
	import { getKeyStorageConfigList } from '#proto/otpki/public/issuance/key_storage_config/v1/key_storage_config-KeyStorageConfigService_connectquery';
	import { splitSecret } from '#proto/otpki/public/issuance/secret_share/v1/secret_share-SecretShareService_connectquery';
	import { resolve } from '$app/paths';

	import Actions from './actions.svelte';

	const auth = getAuthContext();
	const canSnapshot = $derived(
		auth.can(Resource.KEY_STORAGE_CONFIG, Action.READ) ||
			auth.can(Resource.KEY_STORAGE_CONFIG, Action.CREATE)
	);

	setHeaderTitle('Key Storage Configs');

	let snapshotSelected = $state<(() => void) | undefined>(undefined);
	let snapshotAll = $state<(() => void) | undefined>(undefined);

	const columnOptions: ColumnOptions = {
		exclude: ['configData', 'activationCodeToVerify'],
		hide: ['cryptoKeyId', 'pluginData'],
		compoundKeys: { nameKey: 'name' },
		labelMap: {
			enableActivation: 'Enabled',
			autoActivation: 'Auto',
			verifyActivation: 'Verify',
			isActivated: 'Activated'
		},
		groups: {
			Activation: [
				'enableActivation',
				'autoActivation',
				'verifyActivation',
				'isActivated'
			]
		},
		foreignKeys: {
			cryptoKeyId: {
				path: resolve('keys/keys'),
				searchField: 'id',
				displayField: 'name',
				method: getKeyList,
				requestSchema: GetKeyListRequestSchema
			}
		}
	};

	const decorateRow: RowDecorator<KeyStorageConfig> = (row) =>
		row.enableActivation && !row.isActivated
			? {
					style: 'warning',
					title: 'Activation required before this key store is usable'
				}
			: {};

	let showSplitDialog = $state(false);
	let splitSecretInput = $state('');
	let splitThresholdInput = $state('2');
	let splitSharesInput = $state('3');
	let splitGenerateForms = $state(false);
	let splitSharesResult = $state<string[]>([]);

	const downloadFormZip = (zipBytes: Uint8Array) => {
		if (!(zipBytes instanceof Uint8Array) || zipBytes.length === 0) {
			return;
		}

		const timestamp = new Date().toISOString().replace(/\D/g, '').slice(0, 12);
		const fileName = `secret-forms-${timestamp}.zip`;
		const arrayBuffer = new ArrayBuffer(zipBytes.byteLength);
		new Uint8Array(arrayBuffer).set(zipBytes);
		const blob = new Blob([arrayBuffer], { type: 'application/zip' });
		const objectUrl = URL.createObjectURL(blob);
		const link = document.createElement('a');
		link.href = objectUrl;
		link.download = fileName;
		document.body.appendChild(link);
		link.click();
		link.remove();
		URL.revokeObjectURL(objectUrl);
	};

	const splitSecretMutation = createMutation(splitSecret, {
		onSuccess: (response: { shares?: string[]; formZip?: Uint8Array }) => {
			splitSharesResult = response.shares ?? [];
			if (response.formZip && response.formZip.length > 0) {
				downloadFormZip(response.formZip);
			}
			toast.success('Secret split generated', {
				description: 'Secret shares were generated successfully.'
			});
		},
		onError: (error) => {
			toast.error('Split failed', {
				description: error?.message ?? 'Failed to split secret.'
			});
		}
	});

	const handleOpenSplitDialog = () => {
		splitSecretInput = '';
		splitThresholdInput = '2';
		splitSharesInput = '3';
		splitGenerateForms = false;
		splitSharesResult = [];
		showSplitDialog = true;
	};

	const handleSplitSecret = () => {
		const validation = splitSecretFormSchema.safeParse({
			secret: splitSecretInput,
			threshold: splitThresholdInput,
			shares: splitSharesInput,
			generateForms: splitGenerateForms
		});

		if (!validation.success) {
			toast.error('Invalid split request', {
				description:
					validation.error.issues[0]?.message ??
					'Please review the split values and try again.'
			});
			return;
		}

		const { secret, threshold, shares, generateForms } = validation.data;

		splitSecretMutation.mutate({
			secret,
			threshold: BigInt(threshold),
			shares: BigInt(shares),
			generateForms
		});
	};
</script>

<QueryDataTable
	tableId="key-storage-config-list"
	selectable
	method={getKeyStorageConfigList}
	requestSchema={GetKeyStorageConfigListRequestSchema}
	listItemSchema={KeyStorageConfigSchema}
	{columnOptions}
	{decorateRow}
	actions={Actions}
	selectionActions={snapshotSelected && canSnapshot
		? [{ label: 'Snapshot Selected', onclick: snapshotSelected }]
		: []}
>
	{#snippet headerActions(view)}
		<ActionsMenu
			items={[
				...(auth.can(Resource.KEY_STORAGE_CONFIG, Action.CREATE)
					? [
							{
								label: 'Create',
								href: resolve('keys/keystorageconfig/create')
							}
						]
					: []),
				{ label: 'Split', onclick: handleOpenSplitDialog },
				...(canSnapshot
					? [{ label: 'Snapshot All', onclick: () => snapshotAll?.() }]
					: [])
			]}
		/>
		<Actions {view} bind:snapshotSelected bind:snapshotAll />
	{/snippet}
</QueryDataTable>

<AlertDialog open={showSplitDialog}>
	<AlertDialogContent>
		<div class="relative">
			<Button
				type="button"
				variant="ghost"
				size="icon"
				class="absolute top-0 right-0 h-8 w-8"
				onclick={() => (showSplitDialog = false)}
			>
				<X class="h-4 w-4" />
				<span class="sr-only">Close</span>
			</Button>
			<AlertDialogHeader>
				<AlertDialogTitle>Split Secret</AlertDialogTitle>
				<AlertDialogDescription>
					Enter a secret and choose threshold/share count to generate hex
					shares.
				</AlertDialogDescription>
			</AlertDialogHeader>

			<div class="space-y-4 py-4">
				<div class="space-y-2">
					<Label for="split-secret-input">Secret</Label>
					<SecretField
						id="split-secret-input"
						placeholder="Enter secret"
						bind:value={splitSecretInput}
					/>
				</div>

				<div class="flex items-start gap-2 rounded-md border p-3">
					<Checkbox
						id="split-generate-forms"
						bind:checked={splitGenerateForms}
					/>
					<div class="space-y-1">
						<Label for="split-generate-forms">Generate secret forms ZIP</Label>
						<p class="text-xs text-muted-foreground">
							Download printable secret share forms as a .zip archive.
						</p>
					</div>
				</div>

				<div class="grid grid-cols-2 gap-3">
					<div class="space-y-2">
						<Label for="split-threshold-input">Threshold</Label>
						<Input
							id="split-threshold-input"
							type="number"
							min="1"
							bind:value={splitThresholdInput}
						/>
					</div>
					<div class="space-y-2">
						<Label for="split-shares-input">Shares</Label>
						<Input
							id="split-shares-input"
							type="number"
							min="1"
							bind:value={splitSharesInput}
						/>
					</div>
				</div>

				{#if splitSharesResult.length > 0}
					<div class="space-y-2">
						<Label>Secret shares</Label>
						<div class="max-h-64 space-y-2 overflow-y-auto pr-1">
							{#each splitSharesResult as share, index (share)}
								<div class="flex items-center gap-2">
									<div class="w-6 text-right text-xs text-muted-foreground">
										{index + 1}.
									</div>
									<SecretField
										class="flex-1"
										value={share.replace(/^0x/i, '')}
										readonly
										alwaysEditable
										prefix="0x"
									/>
								</div>
							{/each}
						</div>
					</div>
				{/if}
			</div>

			<AlertDialogFooter>
				<Button
					onclick={handleSplitSecret}
					disabled={splitSecretMutation.isPending}
				>
					{splitSecretMutation.isPending ? 'Splitting...' : 'Split'}
				</Button>
			</AlertDialogFooter>
		</div>
	</AlertDialogContent>
</AlertDialog>
