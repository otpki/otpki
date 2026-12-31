<script lang="ts">
	import BaseForm from '#lib/components/form/BaseForm.svelte';
	import { endEntityProfileEntity } from '#lib/entities';
	import { setHeaderTitle } from '#lib/stores/header.svelte';

	interface Props {
		mode: 'create' | 'update';
		initialValues?: Record<string, unknown>;
	}

	let { mode, initialValues: seedValues }: Props = $props();

	setHeaderTitle(
		mode === 'create' ? 'Create End Entity Profile' : 'Edit End Entity Profile'
	);

	const entity = endEntityProfileEntity;
	const fieldOptions = $derived(entity.buildFieldOptions({ mode }));
	const zodSchema = $derived(entity.zodSchema(mode));
	const initialValues = $derived(
		seedValues ?? (mode === 'create' ? entity.createInitialValues : undefined)
	);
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
	{fieldOptions}
	invalidateQueries={entity.invalidateQueries}
	descriptions={{
		create: 'Create a profile configuration for a certificate consumer',
		update: 'Update the end entity profile settings'
	}}
	submitLabels={{
		create: 'Create End Entity Profile',
		update: 'Update End Entity Profile'
	}}
/>
