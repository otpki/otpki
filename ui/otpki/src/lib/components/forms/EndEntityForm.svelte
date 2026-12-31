<script lang="ts">
	import { get } from 'svelte/store';
	import type { SuperForm } from 'sveltekit-superforms';

	import BaseForm from '#lib/components/form/BaseForm.svelte';
	import { buildEndEntityFieldOptions } from '#lib/components/forms/endEntityFieldOptions';
	import { createQuery } from '#lib/pki-query';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import { endEntityFormSchema } from '#lib/types/schemas/endEntityFormSchema';
	import { EndEntitySchema } from '#proto/otpki/common/core/end_entity/v1/end_entity_pb';
	import {
		CreateEndEntityRequestSchema,
		UpdateEndEntityRequestSchema
	} from '#proto/otpki/public/issuance/end_entity/v1/end_entity_pb';
	import {
		createEndEntity,
		getEndEntity,
		updateEndEntity
	} from '#proto/otpki/public/issuance/end_entity/v1/end_entity-EndEntityService_connectquery';
	import { getEndEntityProfile } from '#proto/otpki/public/issuance/end_entity_profile/v1/end_entity_profile-EndEntityProfileService_connectquery';

	interface Props {
		mode: 'create' | 'update';
		initialValues?: Record<string, unknown>;
	}

	let { mode, initialValues: seedValues }: Props = $props();

	setHeaderTitle(mode === 'create' ? 'Create End Entity' : 'Edit End Entity');

	let form = $state<SuperForm<Record<string, unknown>> | undefined>();
	let formData = $state<Record<string, unknown>>({});

	$effect(() => {
		if (!form) {
			formData = {};
			return;
		}
		formData = get(form.form);
		const unsubscribe = form.form.subscribe((value) => {
			formData = value;
		});
		return unsubscribe;
	});

	const endEntityProfileId = $derived(
		formData.endEntityProfileId as string | undefined
	);
	const endEntityProfileQuery = $derived(
		endEntityProfileId
			? createQuery(
					getEndEntityProfile,
					{ id: endEntityProfileId },
					{ enabled: !!endEntityProfileId, staleTime: 0 }
				)
			: undefined
	);
	const endEntityProfile = $derived(endEntityProfileQuery?.data?.profile);

	$effect(() => {
		if (!form || !endEntityProfile?.providerId) return;
		const current = formData;
		if (current.providerId !== endEntityProfile.providerId) {
			form.form.update((data) => ({
				...data,
				providerId: endEntityProfile.providerId
			}));
		}
	});

	const fieldOptions = buildEndEntityFieldOptions(mode);

	const invalidateQueries = {
		create: ['GetEndEntityList', 'GetWorkItemList'],
		update: ['GetEndEntityList', 'GetEndEntity', 'GetWorkItemList']
	};

	const initialValues =
		seedValues ??
		(mode === 'create'
			? {
					providerId: 'x509'
				}
			: undefined);

	const transformFormData = async (formData: Record<string, unknown>) => {
		const endEntity = { ...formData };

		delete endEntity.remainingRequests;
		delete endEntity.passwordClear;
		delete endEntity.createdAt;
		delete endEntity.updatedAt;
		if (mode === 'create') {
			delete endEntity.id;
			delete endEntity.status;
		}

		if (!endEntity.providerId) {
			endEntity.providerId = 'x509';
		}

		if (typeof endEntity.password === 'string') {
			endEntity.password = endEntity.password.trim();
			if (endEntity.password === '') {
				delete endEntity.password;
			}
		}

		if (
			endEntity.status === 0 ||
			endEntity.status === 'END_ENTITY_STATUS_UNSPECIFIED'
		) {
			delete endEntity.status;
		}

		return { endEntity };
	};
</script>

<BaseForm
	{mode}
	entityName="End Entity"
	entityNameShort="End Entity"
	listRoute="/endentities"
	formFieldSchema={EndEntitySchema}
	zodSchema={endEntityFormSchema}
	createMethod={createEndEntity}
	createRequestSchema={CreateEndEntityRequestSchema}
	updateMethod={updateEndEntity}
	updateRequestSchema={UpdateEndEntityRequestSchema}
	getMethod={getEndEntity}
	dataExtractor={(res) => res.endEntity}
	{transformFormData}
	{fieldOptions}
	{invalidateQueries}
	{initialValues}
	bind:form
	descriptions={{
		create: 'Create a end-entity for certificate issuance',
		update: 'Update the end entity settings'
	}}
	submitLabels={{
		create: 'Create End Entity',
		update: 'Update End Entity'
	}}
/>
