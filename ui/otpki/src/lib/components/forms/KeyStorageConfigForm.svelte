<script lang="ts">
	import BaseForm from '#lib/components/form/BaseForm.svelte';
	import { keyStorageConfigEntity } from '#lib/entities';
	import { setHeaderTitle } from '#lib/stores/header.svelte';

	interface Props {
		mode: 'create' | 'update';
		initialValues?: Record<string, unknown>;
	}

	let { mode, initialValues }: Props = $props();

	setHeaderTitle(
		mode === 'create' ? 'Create Key Storage Config' : 'Edit Key Storage Config'
	);

	const entity = keyStorageConfigEntity;
	const fieldOptions = $derived(entity.buildFieldOptions({ mode }));
	const zodSchema = $derived(entity.zodSchema(mode));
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
	{initialValues}
	transformFormData={entity.transformFormData}
	{fieldOptions}
	invalidateQueries={entity.invalidateQueries}
	descriptions={{
		create: 'Create a key storage configuration for keys.',
		update: 'Update the key storage configuration.'
	}}
	submitLabels={{
		create: 'Create Key Storage Config',
		update: 'Update Key Storage Config'
	}}
/>
