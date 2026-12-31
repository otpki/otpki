import type { Message } from '@bufbuild/protobuf';

import { approvalProfileFormSchema } from '#lib/types/schemas/authFormSchema';
import {
	ApprovalProfileSchema,
	GroupSchema,
	RoleSchema,
	UserSchema
} from '#proto/otpki/common/auth/v1/auth_pb';
import {
	CreateApprovalProfileRequestSchema,
	GetApprovalProfileListRequestSchema,
	UpdateApprovalProfileRequestSchema
} from '#proto/otpki/public/auth/approval_profile/v1/approval_profile_pb';
import {
	createApprovalProfile,
	getApprovalProfile,
	getApprovalProfileList,
	updateApprovalProfile
} from '#proto/otpki/public/auth/approval_profile/v1/approval_profile-ApprovalProfileService_connectquery';
import { GetGroupListRequestSchema } from '#proto/otpki/public/auth/group/v1/group_pb';
import { getGroupList } from '#proto/otpki/public/auth/group/v1/group-GroupService_connectquery';
import { GetRoleListRequestSchema } from '#proto/otpki/public/auth/role/v1/role_pb';
import { getRoleList } from '#proto/otpki/public/auth/role/v1/role-RoleService_connectquery';
import { GetUserListRequestSchema } from '#proto/otpki/public/auth/user/v1/user_pb';
import { getUserList } from '#proto/otpki/public/auth/user/v1/user-UserService_connectquery';
import { resolve } from '$app/paths';

import type { EntityDescriptor } from './types';

export const approvalProfileEntity: EntityDescriptor = {
	key: 'approvalProfile',
	entityName: 'Approval Profile',
	entityNameShort: 'Approval Profile',
	listRoute: '/profiles/approvals',
	editRoute: (id) => resolve('/profiles/approvals/[id]/edit', { id }),

	formFieldSchema: ApprovalProfileSchema,
	zodSchema: () => approvalProfileFormSchema,

	createMethod: createApprovalProfile,
	createRequestSchema: CreateApprovalProfileRequestSchema,
	updateMethod: updateApprovalProfile,
	updateRequestSchema: UpdateApprovalProfileRequestSchema,
	getMethod: getApprovalProfile,

	dataExtractor: (res) => (res as { approvalProfile: Message }).approvalProfile,

	invalidateQueries: {
		create: ['GetApprovalProfileList'],
		update: ['GetApprovalProfileList', 'GetApprovalProfile']
	},

	buildFieldOptions: () => ({
		showDescriptions: true,
		fieldConfigs: {
			numApprovalsRequired: {
				label: 'Number of Approvals Required',
				description:
					'The minimum number of approvals needed before a request is accepted'
			},
			approverRoleIds: {
				label: 'Approver Roles',
				description:
					'Roles whose members can approve requests using this profile'
			},
			approverGroupIds: {
				label: 'Approver Groups',
				description:
					'Groups whose members can approve requests using this profile'
			},
			approverUserIds: {
				label: 'Approver Users',
				description:
					'Individual users who can approve requests using this profile'
			}
		},
		queryFields: {
			approverRoleIds: {
				method: getRoleList,
				requestSchema: GetRoleListRequestSchema,
				listItemSchema: RoleSchema,
				valueField: 'id',
				labelField: 'name',
				displayFields: ['id', 'name', 'description'],
				searchFields: ['id', 'name'],
				pageSize: 10,
				createUrl: resolve('auth/roles/create'),
				itemName: 'Role'
			},
			approverGroupIds: {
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
			},
			approverUserIds: {
				method: getUserList,
				requestSchema: GetUserListRequestSchema,
				listItemSchema: UserSchema,
				valueField: 'id',
				labelField: 'username',
				displayFields: ['id', 'username', 'email'],
				searchFields: ['id', 'username', 'email'],
				pageSize: 10,
				createUrl: resolve('auth/users/create'),
				itemName: 'User'
			}
		}
	}),

	list: {
		method: getApprovalProfileList,
		requestSchema: GetApprovalProfileListRequestSchema,
		listItemSchema: ApprovalProfileSchema,
		valueField: 'id',
		labelField: 'name',
		descriptionField: 'description'
	},

	resultId: (data) => (data as { id?: string }).id
};
