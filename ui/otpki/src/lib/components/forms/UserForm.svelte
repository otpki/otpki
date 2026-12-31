<script lang="ts">
	import BaseForm from '#lib/components/form/BaseForm.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type { FormOptions } from '#lib/types/components/form.svelte';
	import { userFormSchema } from '#lib/types/schemas/authFormSchema';
	import { GroupSchema, UserSchema } from '#proto/otpki/common/auth/v1/auth_pb';
	import { GetGroupListRequestSchema } from '#proto/otpki/public/auth/group/v1/group_pb';
	import { getGroupList } from '#proto/otpki/public/auth/group/v1/group-GroupService_connectquery';
	import {
		CreateUserRequestSchema,
		UpdateUserRequestSchema
	} from '#proto/otpki/public/auth/user/v1/user_pb';
	import {
		createUser,
		getUser,
		updateUser
	} from '#proto/otpki/public/auth/user/v1/user-UserService_connectquery';
	import { resolve } from '$app/paths';

	interface Props {
		mode: 'create' | 'update';
	}

	let { mode }: Props = $props();

	setHeaderTitle('Users');

	const fieldOptions: FormOptions = {
		showDescriptions: true,
		exclude: ['oidcIssuer', 'oidcSubject', 'isSystemUser', 'roles'],
		queryFields: {
			groups: {
				method: getGroupList,
				requestSchema: GetGroupListRequestSchema,
				listItemSchema: GroupSchema,
				valueField: 'id',
				labelField: 'name',
				displayFields: ['id', 'name', 'description'],
				searchFields: ['id', 'name'],
				pageSize: 10,
				createUrl: resolve('auth/groups/create'),
				itemName: 'Group'
			}
		}
	};

	const invalidateQueries = {
		create: ['GetUserList'],
		update: ['GetUserList', 'GetUser']
	};

	async function transformFormData(
		formData: Record<string, unknown>
	): Promise<Record<string, unknown>> {
		return { user: formData }; // Need to nest for schema restructure
	}
</script>

<BaseForm
	{mode}
	entityName="User"
	entityNameShort="User"
	listRoute="/auth/users"
	formFieldSchema={UserSchema}
	zodSchema={userFormSchema}
	createMethod={createUser}
	createRequestSchema={CreateUserRequestSchema}
	updateMethod={updateUser}
	updateRequestSchema={UpdateUserRequestSchema}
	getMethod={getUser}
	dataExtractor={(res) => res.user}
	{transformFormData}
	{fieldOptions}
	{invalidateQueries}
	descriptions={{
		create: 'Create a new user account',
		update: 'Update the user account settings'
	}}
/>
