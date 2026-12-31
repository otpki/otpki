<script lang="ts">
	import { create } from '@bufbuild/protobuf';
	import { Atom, ChevronRight, CircleAlert } from '@lucide/svelte';

	import DataPanel from '#lib/components/panel/DataPanel.svelte';
	import KeyDetails from '#lib/components/pki/KeyDetails.svelte';
	import { Alert } from '#lib/components/shadcn/ui/alert';
	import { Badge } from '#lib/components/shadcn/ui/badge';
	import { Card } from '#lib/components/shadcn/ui/card';
	import {
		Collapsible,
		CollapsibleContent,
		CollapsibleTrigger
	} from '#lib/components/shadcn/ui/collapsible';
	import { Skeleton } from '#lib/components/shadcn/ui/skeleton';
	import QueryDataTable from '#lib/components/table/QueryDataTable.svelte';
	import IconTaggedText from '#lib/components/tagged/IconTaggedText.svelte';
	import { createQuery } from '#lib/pki-query';
	import { pluginRegistry } from '#lib/plugins/compiled';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type { ColumnOptions } from '#lib/types/components/table.svelte';
	import type { ParsedKey } from '#lib/utils/key-parser';
	import { parsePublicKeyPem } from '#lib/utils/key-parser';
	import type { Key } from '#proto/otpki/common/core/key/v1/key_pb';
	import { KeyType } from '#proto/otpki/common/core/key/v1/key_pb';
	import { KeySchema } from '#proto/otpki/common/core/key/v1/key_pb';
	import {
		GetKeyListRequestSchema,
		GetKeyRequestSchema,
		GetPQKeyTypesRequestSchema
	} from '#proto/otpki/public/issuance/key/v1/key_pb';
	import {
		getKey,
		getKeyList,
		getPQKeyTypes
	} from '#proto/otpki/public/issuance/key/v1/key-KeyService_connectquery';
	import { GetKeyStorageConfigListRequestSchema } from '#proto/otpki/public/issuance/key_storage_config/v1/key_storage_config_pb';
	import { getKeyStorageConfigList } from '#proto/otpki/public/issuance/key_storage_config/v1/key_storage_config-KeyStorageConfigService_connectquery';
	import { resolve } from '$app/paths';

	import Actions from './actions.svelte';

	const pqQueryInput = $derived(create(GetPQKeyTypesRequestSchema, {}));
	const pqQuery = $derived(createQuery(getPQKeyTypes, pqQueryInput));
	const pqTypes = $derived(pqQuery.data?.data || []);

	setHeaderTitle('Keys');

	let snapshotSelected = $state<(() => void) | undefined>(undefined);

	let selectedKey = $state<Key | null>(null);
	let parsedKey = $state<ParsedKey | null>(null);
	let isPanelOpen = $state(false);
	let isLoadingKey = $state(false);
	let parseError = $state<string | null>(null);
	let keyQueryInput = $state<{ id: string } | null>(null);
	const keyQuery = $derived(
		keyQueryInput
			? createQuery(
					getKey,
					create(GetKeyRequestSchema, { id: keyQueryInput.id })
				)
			: null
	);

	// Effect to parse the public key when key data is loaded
	$effect(() => {
		const publicKeyPem = keyQuery?.data?.key?.publicKeyPem;
		if (publicKeyPem && publicKeyPem.length > 0) {
			parsePublicKeyPem(publicKeyPem)
				.then((parsed) => {
					parsedKey = parsed;
					parseError = null;
				})
				.catch((error) => {
					console.error('Failed to parse public key:', error);
					parseError = error instanceof Error ? error.message : 'Unknown error';
					parsedKey = null;
				})
				.finally(() => {
					isLoadingKey = false;
				});
		} else if (keyQuery?.data && !keyQuery.isLoading) {
			// Key data loaded but no public key PEM
			isLoadingKey = false;
		}
	});

	async function handleRowClick(row: Key) {
		selectedKey = row;
		isPanelOpen = true;
		isLoadingKey = true;
		parsedKey = null;
		parseError = null;
		keyQueryInput = { id: row.id };
	}

	function handlePanelClose() {
		isPanelOpen = false;
		selectedKey = null;
		parsedKey = null;
		parseError = null;
		keyQueryInput = null;
	}

	function getAlgorithmFamily(keyType: KeyType): string {
		const name = KeyType[keyType] || '';
		if (name.includes('RSA')) return 'RSA';
		if (name.includes('ECDSA') || name.includes('EC_')) return 'ECDSA';
		if (name.includes('ED25519') || name.includes('ED448')) return 'EdDSA';
		if (
			name.includes('DILITHIUM') ||
			name.includes('MLDSA') ||
			name.includes('SLHDSA')
		)
			return 'PQC';
		return 'Key';
	}

	const columnOptions: ColumnOptions = {
		exclude: ['publicKeyPem', 'keyConfigData'],
		hide: ['description'],
		compoundKeys: { nameKey: 'name' },
		labelMap: {
			keyStorageConfigId: 'Key Storage Config'
		},
		foreignKeys: {
			keyStorageConfigId: {
				path: resolve('keys/keystorageconfig'),
				searchField: 'id',
				displayField: 'name',
				method: getKeyStorageConfigList,
				requestSchema: GetKeyStorageConfigListRequestSchema
			}
		},
		customRenderers: {
			keyType: (value: unknown) => {
				const enumVal = KeyType[value as number];
				if (!pqTypes?.includes(value as number)) {
					return enumVal;
				}
				return {
					component: IconTaggedText,
					props: {
						icon: Atom,
						text: enumVal,
						iconProps: { size: 16 }
					}
				};
			},
			keyDriverType: (value: unknown) => {
				const id = String(value ?? '');
				return pluginRegistry.keyDrivers.get(id)?.label ?? id;
			}
		}
	};
</script>

<DataPanel
	bind:isOpen={isPanelOpen}
	onClose={handlePanelClose}
	defaultSize={35}
	minSize={25}
	maxSize={50}
>
	<QueryDataTable
		tableId="keys-list"
		selectable
		method={getKeyList}
		requestSchema={GetKeyListRequestSchema}
		listItemSchema={KeySchema}
		{columnOptions}
		actions={Actions}
		onRowClick={handleRowClick}
		selectionActions={snapshotSelected
			? [{ label: 'Snapshot Selected', onclick: snapshotSelected }]
			: []}
	>
		{#snippet headerActions(view)}
			<Actions {view} bind:snapshotSelected />
		{/snippet}
	</QueryDataTable>

	{#snippet panel()}
		<div class="p-4">
			<Collapsible open={true}>
				<Card class="py-0">
					<CollapsibleTrigger class="w-full">
						<div
							class="flex items-center justify-between p-4 transition-colors hover:bg-muted/50"
						>
							<div class="flex items-center gap-2">
								<ChevronRight
									class="h-4 w-4 transition-transform duration-200 in-data-[state=open]:rotate-90"
								/>
								<h3 class="text-sm font-medium">Details</h3>
							</div>
							<div class="flex items-center gap-2">
								{#if isLoadingKey || keyQuery?.isLoading}
									<Skeleton class="h-5 w-20" />
								{:else if selectedKey}
									<Badge variant="outline"
										>{getAlgorithmFamily(selectedKey.keyType)}</Badge
									>
								{/if}
							</div>
						</div>
					</CollapsibleTrigger>
					<CollapsibleContent>
						<div class="p-4 pt-0">
							{#if isLoadingKey || keyQuery?.isLoading}
								<div class="space-y-3">
									<Skeleton class="h-6 w-48" />
									<Skeleton class="h-4 w-32" />
									<Skeleton class="h-24 w-full" />
								</div>
							{:else if parseError}
								<Alert variant="destructive">
									<CircleAlert class="h-4 w-4" />
									<p>Failed to parse public key</p>
									<p class="mt-1 text-sm text-muted-foreground">
										{parseError}
									</p>
								</Alert>
								{#if keyQuery?.data?.key}
									<div class="mt-4">
										<KeyDetails key={keyQuery.data.key} {parsedKey} {pqTypes} />
									</div>
								{/if}
							{:else if keyQuery?.data?.key}
								<KeyDetails key={keyQuery.data.key} {parsedKey} {pqTypes} />
							{:else}
								<p class="text-sm text-muted-foreground">
									Select a key to view details
								</p>
							{/if}
						</div>
					</CollapsibleContent>
				</Card>
			</Collapsible>
		</div>
	{/snippet}
</DataPanel>
