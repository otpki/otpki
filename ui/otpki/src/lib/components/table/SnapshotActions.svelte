<script lang="ts">
	import type { MessageInitShape } from '@bufbuild/protobuf';
	import { create, fromJsonString, toJsonString } from '@bufbuild/protobuf';
	import {
		Camera,
		CircleAlert,
		Download,
		LoaderCircle,
		Upload
	} from '@lucide/svelte';
	import { toast } from 'svelte-sonner';

	import { registry } from '#gen/registry';
	import FileUploadField from '#lib/components/form/FileUploadField.svelte';
	import * as Alert from '#lib/components/shadcn/ui/alert';
	import { Button } from '#lib/components/shadcn/ui/button';
	import * as Dialog from '#lib/components/shadcn/ui/dialog';
	import * as Tabs from '#lib/components/shadcn/ui/tabs';
	import ImportResultSummary from '#lib/components/snapshot/ImportResultSummary.svelte';
	import ModelSummary from '#lib/components/snapshot/ModelSummary.svelte';
	import RestoreOptions from '#lib/components/snapshot/RestoreOptions.svelte';
	import {
		callUnaryMethod,
		createMutation,
		getTransport,
		paginationRequest,
		useQueryClient
	} from '#lib/pki-query';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import type { TableView } from '#lib/types/components/table.svelte';
	import {
		type ConflictStrategyKey,
		countModels,
		exportKeyForType,
		type ExportModel,
		strategyForKey
	} from '#lib/utils/export-data';
	import { Action, type Resource } from '#proto/otpki/common/auth/v1/auth_pb';
	import {
		type ExportData,
		ExportDataSchema,
		ExportPaginationSchema,
		ImportOptionsSchema,
		type ImportResult
	} from '#proto/otpki/common/core/importer/v1/importer_pb';
	import {
		exportData,
		importData
	} from '#proto/otpki/public/importer/v1/importer-ImporterService_connectquery';

	interface Props extends TableView {
		resource: Resource;
		label: string;
		open?: boolean;
		scoped?: boolean;
	}

	let {
		listItemSchema,
		selection,
		resource,
		label,
		open = $bindable(false),
		scoped = $bindable(false)
	}: Props = $props();

	const auth = getAuthContext();
	const transport = getTransport();
	const queryClient = useQueryClient();

	const canBackup = $derived(auth.can(resource, Action.READ));
	const canRestore = $derived(auth.can(resource, Action.CREATE));

	let activeTab = $state('backup');
	$effect(() => {
		if (open) activeTab = canBackup ? 'backup' : 'restore';
	});

	function handleOpenChange(isOpen: boolean) {
		if (!isOpen) closeDialog();
	}

	function closeDialog() {
		open = false;
		scoped = false;
		backupError = undefined;
		backupData = undefined;
		backupCounts = [];
		snapshotJson = undefined;
		restoreFile = undefined;
		parsedRestore = undefined;
		parseError = undefined;
		importResult = undefined;
		conflictStrategy = 'error';
		dryRun = false;
	}

	const ownKey = $derived(exportKeyForType(listItemSchema?.typeName));

	let isBackingUp = $state(false);
	let backupError = $state<string | undefined>(undefined);
	let backupData = $state<ExportData | undefined>(undefined);
	let backupCounts = $state<ExportModel[]>([]);
	let snapshotJson = $state<string | undefined>(undefined);

	const backupTotal = $derived(
		backupCounts.reduce((sum, m) => sum + m.count, 0)
	);
	const snapshotSizeLabel = $derived.by(() => {
		const bytes = snapshotJson?.length ?? 0;
		if (bytes < 1024) return `${bytes} B`;
		if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
		if (bytes < 1073741824) return `${(bytes / 1048576).toFixed(1)} MB`;
		return `${(bytes / 1073741824).toFixed(1)} GB`;
	});

	async function handleSnapshot() {
		if (!ownKey || isBackingUp) return;
		isBackingUp = true;
		backupError = undefined;
		backupData = undefined;
		backupCounts = [];
		snapshotJson = undefined;
		try {
			const pagination: Record<
				string,
				ReturnType<typeof paginationRequest>
			> = {};
			pagination[ownKey] = paginationRequest({
				filters: scoped ? (selection?.filters ?? []) : [],
				filterGroups: scoped ? (selection?.filterGroups ?? []) : []
			});
			const response = await callUnaryMethod(transport, exportData, {
				exportPagination: create(
					ExportPaginationSchema,
					pagination as MessageInitShape<typeof ExportPaginationSchema>
				)
			});
			for (const model of countModels(
				response.data ?? create(ExportDataSchema)
			)) {
				backupCounts = [...backupCounts, model];
			}
			backupData = response.data;
			snapshotJson = backupData
				? toJsonString(ExportDataSchema, backupData, {
						prettySpaces: 2,
						registry
					})
				: undefined;
		} catch (error) {
			backupError = `Failed to snapshot ${label}: ${error instanceof Error ? error.message : String(error)}`;
		} finally {
			isBackingUp = false;
		}
	}

	function cancelBackup() {
		backupError = undefined;
		backupData = undefined;
		backupCounts = [];
		snapshotJson = undefined;
	}

	function downloadSnapshot(json: string) {
		const stamp = new Date().toISOString().slice(0, 19).replaceAll(':', '-');
		const slug = label.toLowerCase().replaceAll(' ', '-');
		const url = URL.createObjectURL(
			new Blob([json], { type: 'application/json' })
		);
		const anchor = document.createElement('a');
		anchor.href = url;
		anchor.download = `otpki-${slug}-snapshot-${stamp}.json`;
		anchor.click();
		URL.revokeObjectURL(url);
	}

	let restoreFile = $state<File | undefined>(undefined);
	let parsedRestore = $state<ExportData | undefined>(undefined);
	let parseError = $state<string | undefined>(undefined);

	let conflictStrategy = $state<ConflictStrategyKey>('error');
	let dryRun = $state(false);
	let importResult = $state<ImportResult | undefined>(undefined);

	const restoreCounts = $derived(
		parsedRestore ? countModels(parsedRestore) : []
	);
	const restoreTotal = $derived(
		restoreCounts.reduce((sum, m) => sum + m.count, 0)
	);
	const applied = $derived(!!importResult && !importResult.dryRun);

	async function handleFileChange(file: File | undefined) {
		restoreFile = file;
		parsedRestore = undefined;
		parseError = undefined;
		importResult = undefined;
		if (!file) return;
		try {
			parsedRestore = fromJsonString(ExportDataSchema, await file.text(), {
				ignoreUnknownFields: true,
				registry
			});
		} catch (error) {
			parseError = `Not a valid snapshot file: ${error instanceof Error ? error.message : String(error)}`;
		}
	}

	const restoreMutation = createMutation(importData, {
		onSuccess: (response) => {
			importResult = response.result;
			if (dryRun) {
				toast.success('Dry run complete', {
					description: 'No changes were made.'
				});
				return;
			}
			toast.success('Restore complete', {
				description: 'The snapshot has been successfully restored.'
			});
			queryClient.invalidateQueries({
				predicate: (query) => query.queryKey[0] === 'connect-query'
			});
		},
		onError: (error) => {
			toast.error(dryRun ? 'Dry run failed' : 'Restore failed', {
				description: error.message
			});
		}
	});

	function handleRestore() {
		if (!parsedRestore) return;
		importResult = undefined;
		restoreMutation.mutate({
			data: parsedRestore,
			options: create(ImportOptionsSchema, {
				conflictStrategy: strategyForKey(conflictStrategy),
				dryRun
			})
		});
	}
</script>

<Dialog.Root bind:open onOpenChange={handleOpenChange}>
	<Dialog.Content class="flex max-h-[85vh] flex-col gap-0 p-0 sm:max-w-lg">
		<Dialog.Header class="border-b px-6 py-4">
			<Dialog.Title>Snapshot {label}</Dialog.Title>
			<Dialog.Description>
				Back up or restore {label} as a JSON snapshot.
			</Dialog.Description>
		</Dialog.Header>

		<Tabs.Root
			bind:value={activeTab}
			class="flex min-h-0 flex-1 flex-col gap-0"
		>
			<div class="border-b px-6 py-3">
				<Tabs.List class="grid w-full grid-cols-2">
					<Tabs.Trigger value="backup" disabled={!canBackup}>
						<Download class="size-4" />
						Backup
					</Tabs.Trigger>
					<Tabs.Trigger value="restore" disabled={!canRestore}>
						<Upload class="size-4" />
						Restore
					</Tabs.Trigger>
				</Tabs.List>
			</div>

			<div class="max-h-112 overflow-y-auto px-6 py-4">
				<Tabs.Content value="backup" class="space-y-4">
					<p class="text-sm text-muted-foreground">
						{#if scoped && selection}
							Back up {selection.label} as a JSON snapshot.
						{:else}
							Back up all {label} as a JSON snapshot.
						{/if}
					</p>
					{#if backupError}
						<Alert.Root variant="destructive">
							<CircleAlert class="size-4" />
							<Alert.Title>Snapshot failed</Alert.Title>
							<Alert.Description>{backupError}</Alert.Description>
						</Alert.Root>
					{:else if isBackingUp}
						<div class="flex items-center gap-2 text-sm text-muted-foreground">
							<LoaderCircle class="size-4 animate-spin" />
							Capturing snapshot...
						</div>
						{#if backupCounts.length > 0}
							<ModelSummary
								title="Captured so far"
								models={backupCounts}
								total={backupTotal}
							/>
						{/if}
					{:else if backupData}
						{#if backupCounts.length > 0}
							<ModelSummary
								title="This snapshot contains"
								models={backupCounts}
								total={backupTotal}
							/>
						{:else}
							<Alert.Root variant="destructive">
								<CircleAlert class="size-4" />
								<Alert.Title>Nothing to snapshot</Alert.Title>
								<Alert.Description>
									There are no {label} records to export.
								</Alert.Description>
							</Alert.Root>
						{/if}
					{/if}
				</Tabs.Content>

				<Tabs.Content value="restore" class="space-y-4">
					{#if applied && importResult}
						<ImportResultSummary result={importResult} />
					{:else}
						<p class="text-sm text-muted-foreground">
							Restore {label} from a snapshot file.
						</p>
						<FileUploadField
							class="pt-0"
							value={restoreFile}
							config={{ accept: '.json,application/json', readAs: 'text' }}
							onchange={handleFileChange}
						/>
						{#if parseError}
							<Alert.Root variant="destructive">
								<CircleAlert class="size-4" />
								<Alert.Title>Invalid snapshot file</Alert.Title>
								<Alert.Description>{parseError}</Alert.Description>
							</Alert.Root>
						{:else if parsedRestore}
							{#if restoreCounts.length > 0}
								<ModelSummary
									title="This snapshot contains"
									models={restoreCounts}
									total={restoreTotal}
								/>
							{:else}
								<Alert.Root variant="destructive">
									<CircleAlert class="size-4" />
									<Alert.Title>Empty snapshot</Alert.Title>
									<Alert.Description>
										The snapshot contains no records to restore.
									</Alert.Description>
								</Alert.Root>
							{/if}
						{/if}

						{#if parsedRestore && restoreCounts.length > 0}
							<RestoreOptions bind:strategy={conflictStrategy} bind:dryRun />
						{/if}

						{#if importResult}
							<ImportResultSummary result={importResult} />
						{/if}
					{/if}
				</Tabs.Content>
			</div>
		</Tabs.Root>

		<Dialog.Footer class="border-t px-6 py-4">
			{#if activeTab === 'backup'}
				{#if backupData}
					<Button variant="outline" onclick={cancelBackup}>Cancel</Button>
					{#if backupCounts.length > 0}
						<Button
							onclick={() => snapshotJson && downloadSnapshot(snapshotJson)}
							disabled={!snapshotJson}
						>
							<Download class="size-4" />
							Download Snapshot ({snapshotSizeLabel})
						</Button>
					{/if}
				{:else}
					<Button variant="outline" onclick={closeDialog}>Cancel</Button>
					<Button onclick={handleSnapshot} disabled={!canBackup || isBackingUp}>
						{#if isBackingUp}
							<LoaderCircle class="size-4 animate-spin" />
							Backing up...
						{:else}
							<Camera class="size-4" />
							Start Backup
						{/if}
					</Button>
				{/if}
			{:else if applied}
				<Button onclick={closeDialog}>Done</Button>
			{:else}
				<Button variant="outline" onclick={closeDialog}>Cancel</Button>
				<Button
					onclick={handleRestore}
					disabled={!parsedRestore ||
						restoreCounts.length === 0 ||
						restoreMutation.isPending}
				>
					{#if restoreMutation.isPending}
						<LoaderCircle class="size-4 animate-spin" />
						{dryRun ? 'Simulating...' : 'Restoring...'}
					{:else}
						<Upload class="size-4" />
						{dryRun ? 'Simulate dry run' : 'Restore'}
					{/if}
				</Button>
			{/if}
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
