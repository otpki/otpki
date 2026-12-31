<script lang="ts">
	import { fromJson, type JsonValue } from '@bufbuild/protobuf';
	import { get as storeGet } from 'svelte/store';
	import type { SuperForm } from 'sveltekit-superforms';

	import { registry } from '#gen/registry';
	import MutationForm from '#lib/components/form/MutationForm.svelte';
	import { Button } from '#lib/components/shadcn/ui/button';
	import * as Card from '#lib/components/shadcn/ui/card';
	import { getEntity, mergeFieldOptions } from '#lib/entities';
	import type { WizardState } from '#lib/stores/wizard.svelte';
	import type { EntityWizardStep } from '#lib/types/wizard';
	import { cn } from '#lib/utils/shadcn';

	import EntityPicker from './EntityPicker.svelte';

	interface Props {
		step: EntityWizardStep;
		wizard: WizardState;
		onDone: () => void;
	}

	let { step, wizard, onDone }: Props = $props();

	const entity = getEntity(step.entity);
	const ctx = $derived(wizard.context);

	let mode = $state<'create' | 'existing'>(
		wizard.resultFor(step.id)?.status === 'existing' ? 'existing' : 'create'
	);
	let pickedId = $state(wizard.resultFor(step.id)?.entityId ?? '');
	let pickedLabel = $state(wizard.resultFor(step.id)?.label ?? '');
	let form = $state<SuperForm<Record<string, unknown>> | undefined>();

	const mergedOptions = $derived(
		mergeFieldOptions(
			entity.buildFieldOptions({ mode: 'create' }),
			step.options?.(ctx)
		)
	);

	// A saved draft replaces step defaults entirely: it already captured them.
	// Reviving through fromJson keeps google.protobuf.Any values (provider
	// configs, stored as {'@type': ...}) intact instead of mangling them.
	const revivedDraft = $derived.by(() => {
		const draft = wizard.draftFor(step.id);
		if (!draft) return undefined;
		try {
			return fromJson(entity.formFieldSchema, draft as JsonValue, {
				ignoreUnknownFields: true,
				registry
			});
		} catch {
			return draft;
		}
	});

	const initialValues = $derived(
		revivedDraft ?? {
			...entity.createInitialValues,
			...step.initialValues?.(ctx)
		}
	);

	// Persist draft values, debounced, so a half-finished step can resume.
	// Non-serializable values (File handles, raw bytes) are dropped.
	let draftTimer: ReturnType<typeof setTimeout> | undefined;
	$effect(() => {
		if (!form) return;
		return form.form.subscribe((data) => {
			clearTimeout(draftTimer);
			draftTimer = setTimeout(() => {
				try {
					const sanitized = JSON.parse(
						JSON.stringify(data, (_key, value) =>
							(typeof File !== 'undefined' && value instanceof File) ||
							value instanceof Uint8Array
								? undefined
								: value
						)
					) as Record<string, unknown>;
					wizard.saveDraft(step.id, sanitized);
				} catch {
					/* unserializable draft — skip persistence this round */
				}
			}, 600);
		});
	});

	function handleCreated(data: Record<string, unknown>) {
		const entityId = entity.resultId?.(data);
		const formData = form ? storeGet(form.form) : {};
		const name = (formData as Record<string, unknown>).name;
		wizard.complete(step.id, {
			status: 'created',
			entityId,
			label: typeof name === 'string' && name ? name : entityId
		});
		wizard.clearDraft(step.id);
		onDone();
	}

	function handleExisting() {
		wizard.complete(step.id, {
			status: 'existing',
			entityId: pickedId,
			label: pickedLabel || pickedId
		});
		onDone();
	}
</script>

<div class="space-y-4">
	{#if step.allowExisting}
		<div class="grid max-w-md grid-cols-2 gap-2">
			<button
				type="button"
				onclick={() => (mode = 'create')}
				class={cn(
					'rounded-lg border px-4 py-2.5 text-sm font-medium transition-colors',
					mode === 'create'
						? 'border-primary bg-primary/5 text-foreground ring-1 ring-primary'
						: 'text-muted-foreground hover:bg-muted/40'
				)}
			>
				Create new
			</button>
			<button
				type="button"
				onclick={() => (mode = 'existing')}
				class={cn(
					'rounded-lg border px-4 py-2.5 text-sm font-medium transition-colors',
					mode === 'existing'
						? 'border-primary bg-primary/5 text-foreground ring-1 ring-primary'
						: 'text-muted-foreground hover:bg-muted/40'
				)}
			>
				Use existing
			</button>
		</div>
	{/if}

	{#if mode === 'create'}
		{#if entity.createMethod && entity.createRequestSchema}
			<MutationForm
				bind:form
				method={entity.createMethod}
				requestSchema={entity.createRequestSchema}
				zodSchema={entity.zodSchema('create')}
				formFieldSchema={entity.formFieldSchema}
				fieldOptions={mergedOptions}
				{initialValues}
				transformFormData={entity.transformFormData}
				invalidateQueries={entity.invalidateQueries?.create}
				title={step.title}
				description={step.description}
				submitLabel={step.submitLabel ??
					`Create ${entity.entityNameShort} & continue`}
				editMode={false}
				onSuccess={handleCreated}
			/>
		{:else}
			<Card.Root>
				<Card.Content class="p-6 text-sm text-muted-foreground">
					{entity.entityName}s cannot be created from this screen.
				</Card.Content>
			</Card.Root>
		{/if}
	{:else}
		<Card.Root class="mx-auto my-8 max-w-4xl py-0 shadow-lg">
			<div
				class="border-b bg-linear-to-br from-primary/5 via-background to-muted/10 px-4 py-4 @2xl:px-8 @2xl:py-6"
			>
				<h2 class="text-xl font-bold tracking-tight text-foreground">
					{step.title}
				</h2>
				{#if step.description}
					<p class="mt-2 max-w-2xl text-sm text-muted-foreground">
						{step.description}
					</p>
				{/if}
			</div>
			<Card.Content class="p-4">
				<EntityPicker
					{entity}
					bind:value={pickedId}
					onselect={(_value, itemLabel) => (pickedLabel = itemLabel)}
				/>
			</Card.Content>
			<Card.Footer class="flex justify-end px-4 py-4">
				<Button disabled={!pickedId} onclick={handleExisting}>
					Use selected & continue
				</Button>
			</Card.Footer>
		</Card.Root>
	{/if}
</div>
