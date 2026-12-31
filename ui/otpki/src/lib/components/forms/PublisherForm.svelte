<script lang="ts">
	import { ChevronDown, Plug, Send } from '@lucide/svelte';
	import { toast } from 'svelte-sonner';

	import BaseForm from '#lib/components/form/BaseForm.svelte';
	import { Button } from '#lib/components/shadcn/ui/button';
	import * as DropdownMenu from '#lib/components/shadcn/ui/dropdown-menu';
	import { publisherEntity } from '#lib/entities';
	import { createMutation } from '#lib/pki-query';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import { PublisherTriggerEvent } from '#proto/otpki/common/core/publisher/v1/publisher_pb';
	import {
		testPublisherConnection,
		testPublisherPublish
	} from '#proto/otpki/public/issuance/publisher/v1/publisher-PublisherService_connectquery';

	interface Props {
		mode: 'create' | 'update';
		initialValues?: Record<string, unknown>;
	}

	let { mode, initialValues }: Props = $props();

	setHeaderTitle(mode === 'create' ? 'Create Publisher' : 'Edit Publisher');

	const entity = publisherEntity;
	const fieldOptions = $derived(entity.buildFieldOptions({ mode }));
	const zodSchema = $derived(entity.zodSchema(mode));

	const testConnection = createMutation(testPublisherConnection);
	const testPublish = createMutation(testPublisherPublish);

	const testEvents = [
		{
			label: 'Certificate Issued',
			value: PublisherTriggerEvent.CERTIFICATE_ISSUED
		},
		{
			label: 'Certificate Revoked',
			value: PublisherTriggerEvent.CERTIFICATE_REVOKED
		},
		{
			label: 'Revocation List Published',
			value: PublisherTriggerEvent.REVOCATION_LIST_PUBLISHED
		},
		{
			label: 'End Entity Credentials Issued',
			value: PublisherTriggerEvent.END_ENTITY_CREDENTIALS_ISSUED
		}
	];

	const formInitialValues = $derived(
		initialValues ??
			(mode === 'create' ? entity.createInitialValues : undefined)
	);

	async function runTest(
		getData: () => Promise<Record<string, unknown>>,
		event?: PublisherTriggerEvent
	) {
		const eventName =
			event !== undefined
				? (testEvents.find((e) => e.value === event)?.label ?? '')
				: '';
		const successTitle = eventName
			? `Test publish (${eventName}) succeeded`
			: 'Connection successful';
		const failTitle = eventName
			? `Test publish (${eventName}) failed`
			: 'Connection failed';
		const fail = (e: unknown) => {
			const message = e instanceof Error ? e.message : String(e);
			toast.error(failTitle, { description: message });
		};
		try {
			const publisher = await getData();
			if (event !== undefined) {
				testPublish.mutate(
					{ publisher, triggerEvent: event },
					{ onSuccess: () => toast.success(successTitle), onError: fail }
				);
			} else {
				testConnection.mutate(
					{ publisher },
					{ onSuccess: () => toast.success(successTitle), onError: fail }
				);
			}
		} catch (e: unknown) {
			fail(e);
		}
	}
</script>

<BaseForm
	{mode}
	entityName={entity.entityName}
	entityNameShort={entity.entityNameShort}
	listRoute={entity.listRoute}
	formFieldSchema={entity.formFieldSchema}
	{zodSchema}
	createMethod={entity.createMethod}
	createRequestSchema={entity.createRequestSchema}
	updateMethod={entity.updateMethod}
	updateRequestSchema={entity.updateRequestSchema}
	getMethod={entity.getMethod}
	dataExtractor={entity.dataExtractor}
	initialValues={formInitialValues}
	{fieldOptions}
	invalidateQueries={entity.invalidateQueries}
	descriptions={{
		create:
			'Create a publisher to deliver certificates, CRLs, and credentials.',
		update: 'Update the publisher.'
	}}
	submitLabels={{ create: 'Create Publisher', update: 'Update Publisher' }}
>
	{#snippet footerActions({ formData, getTransformedFormData })}
		{@const isTesting = testConnection.isPending || testPublish.isPending}
		<DropdownMenu.Root>
			<DropdownMenu.Trigger>
				{#snippet child({ props })}
					<Button
						type="button"
						variant="outline"
						disabled={isTesting || !formData.publisherType}
						{...props}
					>
						{isTesting ? 'Testing…' : 'Test'}
						<ChevronDown class="ml-1 h-4 w-4 opacity-60" />
					</Button>
				{/snippet}
			</DropdownMenu.Trigger>
			<DropdownMenu.Content align="end" class="w-56">
				<DropdownMenu.Group>
					<DropdownMenu.GroupHeading
						class="text-xs font-normal tracking-wider text-muted-foreground uppercase"
					>
						Connection
					</DropdownMenu.GroupHeading>
					<DropdownMenu.Item onclick={() => runTest(getTransformedFormData)}>
						<Plug class="size-4" />
						Check connectivity
					</DropdownMenu.Item>
				</DropdownMenu.Group>
				<DropdownMenu.Separator />
				<DropdownMenu.Group>
					<DropdownMenu.GroupHeading
						class="text-xs font-normal tracking-wider text-muted-foreground uppercase"
					>
						Publish synthetic artifact
					</DropdownMenu.GroupHeading>
					{#each testEvents as { label, value } (value)}
						<DropdownMenu.Item
							disabled={!formData.publisherType}
							onclick={() => runTest(getTransformedFormData, value)}
						>
							<Send class="size-4" />
							{label}
						</DropdownMenu.Item>
					{/each}
				</DropdownMenu.Group>
			</DropdownMenu.Content>
		</DropdownMenu.Root>
	{/snippet}
</BaseForm>
