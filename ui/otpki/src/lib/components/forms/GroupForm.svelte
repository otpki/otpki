<script lang="ts">
	import BaseForm from '#lib/components/form/BaseForm.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type { FormOptions } from '#lib/types/components/form.svelte';
	import { groupFormSchema } from '#lib/types/schemas/authFormSchema';
	import { GroupSchema } from '#proto/otpki/common/auth/v1/auth_pb';
	import {
		CreateGroupRequestSchema,
		UpdateGroupRequestSchema
	} from '#proto/otpki/public/auth/group/v1/group_pb';
	import {
		createGroup,
		getGroup,
		updateGroup
	} from '#proto/otpki/public/auth/group/v1/group-GroupService_connectquery';

	interface Props {
		mode: 'create' | 'update';
	}

	let { mode }: Props = $props();

	setHeaderTitle('Groups');

	const fieldOptions: FormOptions = {
		showDescriptions: true
	};

	const invalidateQueries = {
		create: ['GetGroupList'],
		update: ['GetGroupList', 'GetGroup']
	};
</script>

<BaseForm
	{mode}
	entityName="Group"
	entityNameShort="Group"
	listRoute="/auth/groups"
	formFieldSchema={GroupSchema}
	zodSchema={groupFormSchema}
	createMethod={createGroup}
	createRequestSchema={CreateGroupRequestSchema}
	updateMethod={updateGroup}
	updateRequestSchema={UpdateGroupRequestSchema}
	getMethod={getGroup}
	dataExtractor={(res) => res.group}
	{fieldOptions}
	{invalidateQueries}
	descriptions={{
		create: 'Create a new group for organizing users',
		update: 'Update the group settings'
	}}
/>
