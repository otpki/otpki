<script lang="ts">
	import BaseForm from '#lib/components/form/BaseForm.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type { FormOptions } from '#lib/types/components/form.svelte';
	import { roleFormSchema } from '#lib/types/schemas/authFormSchema';
	import { RoleSchema } from '#proto/otpki/common/auth/v1/auth_pb';
	import {
		CreateRoleRequestSchema,
		UpdateRoleRequestSchema
	} from '#proto/otpki/public/auth/role/v1/role_pb';
	import {
		createRole,
		getRole,
		updateRole
	} from '#proto/otpki/public/auth/role/v1/role-RoleService_connectquery';

	interface Props {
		mode: 'create' | 'update';
	}

	let { mode }: Props = $props();

	setHeaderTitle('Roles');

	const fieldOptions: FormOptions = {
		showDescriptions: true
	};

	const invalidateQueries = {
		create: ['GetRoleList'],
		update: ['GetRoleList', 'GetRole']
	};
</script>

<BaseForm
	{mode}
	entityName="Role"
	entityNameShort="Role"
	listRoute="/auth/roles"
	formFieldSchema={RoleSchema}
	zodSchema={roleFormSchema}
	createMethod={createRole}
	createRequestSchema={CreateRoleRequestSchema}
	updateMethod={updateRole}
	updateRequestSchema={UpdateRoleRequestSchema}
	getMethod={getRole}
	dataExtractor={(res) => res.role}
	{fieldOptions}
	{invalidateQueries}
	descriptions={{
		create: 'Create a new role for permission management',
		update: 'Update the role settings'
	}}
/>
