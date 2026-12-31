<script lang="ts">
	import BaseForm from '#lib/components/form/BaseForm.svelte';
	import { certificateProfileEntity } from '#lib/entities';
	import { setHeaderTitle } from '#lib/stores/header.svelte';

	interface Props {
		mode: 'create' | 'update';
		initialValues?: Record<string, unknown>;
	}

	let { mode, initialValues: seedValues }: Props = $props();

	setHeaderTitle(
		mode === 'create'
			? 'Create Certificate Profile'
			: 'Edit Certificate Profile'
	);

	const entity = certificateProfileEntity;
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
	titles={{
		create: 'Create Certificate Profile',
		update: 'Edit Certificate Profile'
	}}
	descriptions={{
		create: 'Create a profile configuration for a certificate creator',
		update: 'Update the certificate profile settings'
	}}
	submitLabels={{
		create: 'Create Certificate Profile',
		update: 'Update Certificate Profile'
	}}
/>
