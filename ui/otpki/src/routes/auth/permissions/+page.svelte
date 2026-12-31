<script lang="ts">
	/* eslint-disable svelte/require-each-key */
	/* eslint-disable svelte/prefer-svelte-reactivity */
	import { create } from '@bufbuild/protobuf';
	import {
		Check,
		ChevronRight,
		Circle,
		KeyRound,
		LoaderCircle,
		Save,
		Shield,
		Sparkles,
		Users,
		UsersRound,
		X
	} from '@lucide/svelte';
	import { Accordion as AccordionPrimitive } from 'bits-ui';
	import * as _ from 'lodash-es';
	import { toast } from 'svelte-sonner';

	import ObjectPermissionRow from '#lib/components/permissions/ObjectPermissionRow.svelte';
	import * as Accordion from '#lib/components/shadcn/ui/accordion';
	import { Badge } from '#lib/components/shadcn/ui/badge';
	import { Button } from '#lib/components/shadcn/ui/button';
	import * as Card from '#lib/components/shadcn/ui/card';
	import { Checkbox } from '#lib/components/shadcn/ui/checkbox';
	import * as DropdownMenu from '#lib/components/shadcn/ui/dropdown-menu';
	import { Skeleton } from '#lib/components/shadcn/ui/skeleton';
	import * as Tabs from '#lib/components/shadcn/ui/tabs';
	import {
		createMutation,
		createQuery,
		paginationRequest,
		useQueryClient
	} from '#lib/pki-query';
	import { pluginRegistry } from '#lib/plugins/compiled';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import {
		allow,
		type PermissionTemplate,
		permissionTemplates as basePermissionTemplates
	} from '#lib/types/templates/permissions';
	import { cn } from '#lib/utils/shadcn';
	import {
		Action,
		type ActionMetadata,
		type Group,
		type Permission,
		PermissionSchema,
		Resource,
		type ResourceActions,
		type Role,
		type User
	} from '#proto/otpki/common/auth/v1/auth_pb';
	import { GetGroupListRequestSchema } from '#proto/otpki/public/auth/group/v1/group_pb';
	import { getGroupList } from '#proto/otpki/public/auth/group/v1/group-GroupService_connectquery';
	import { getAllResources } from '#proto/otpki/public/auth/resource/v1/resource-ResourceService_connectquery';
	import { GetRoleListRequestSchema } from '#proto/otpki/public/auth/role/v1/role_pb';
	import {
		getRoleList,
		getRolePermissions,
		setRolePermissions
	} from '#proto/otpki/public/auth/role/v1/role-RoleService_connectquery';
	import { GetUserListRequestSchema } from '#proto/otpki/public/auth/user/v1/user_pb';
	import {
		getUserList,
		updateUser
	} from '#proto/otpki/public/auth/user/v1/user-UserService_connectquery';

	setHeaderTitle('Permissions');

	const queryClient = useQueryClient();
	const auth = getAuthContext();

	// Roles
	const rolesQuery = createQuery(
		getRoleList,
		create(GetRoleListRequestSchema, {
			// TODO: Currently hardcoded 100 row limit, eventually build out "infinite scrolling" background pagination
			pagination: paginationRequest({ pageSize: BigInt(100) })
		})
	);

	// Users
	const usersQuery = createQuery(
		getUserList,
		create(GetUserListRequestSchema, {
			pagination: paginationRequest({ pageSize: BigInt(100) })
		})
	);

	// Groups
	const groupsQuery = createQuery(
		getGroupList,
		create(GetGroupListRequestSchema, {
			pagination: paginationRequest({ pageSize: BigInt(100) })
		})
	);

	// Resources + valid Actions
	const resourcesQuery = createQuery(getAllResources, {});

	// State
	let selectedRoleId = $state<string | null>(null);
	let selectedUserId = $state<string | null>(null);
	let activeTab = $state<string>('roles');
	let pendingPermissions = $state<Map<string, Permission>>(new Map());
	let pendingRemovals = $state<Set<string>>(new Set());
	let hasUnsavedChanges = $state<boolean>(false);
	const disableEdit = $derived(!auth.can(Resource.ROLE, Action.UPDATE));
	const disableUserEdit = $derived(!auth.can(Resource.USER, Action.UPDATE));
	const roles = $derived((rolesQuery.data?.data ?? []) as Role[]);
	const users = $derived((usersQuery.data?.data ?? []) as User[]);
	const allGroups = $derived((groupsQuery.data?.data ?? []) as Group[]);
	const permissionTemplates = $derived(
		basePermissionTemplates.map((template) => ({
			...template,
			permissions: [
				...template.permissions,
				...pluginRegistry.permissions
					.presetPermissions(template.id)
					.map(([resource, action]) => allow(resource, action))
			]
		}))
	);
	const resourceActions = $derived(
		[
			{
				resource: Resource.UNSPECIFIED,
				actions: [Action.UNSPECIFIED],
				label: 'All Resources',
				actionMetadata: [
					{ action: Action.UNSPECIFIED, label: 'All' } as ActionMetadata
				]
			}
		].concat(resourcesQuery.data?.resources ?? []) as ResourceActions[]
	);
	const actionLabels = $derived.by(() => {
		const labels = new Map<Action, string>();
		for (const value of Object.values(Action)) {
			if (typeof value !== 'number') continue;
			const name = Action[value];
			labels.set(
				value,
				!name || name === 'UNSPECIFIED'
					? 'All'
					: name.charAt(0) + name.slice(1).toLowerCase()
			);
		}
		for (const resource of resourceActions) {
			for (const metadata of resource.actionMetadata) {
				labels.set(metadata.action, metadata.label || String(metadata.action));
			}
		}
		return labels;
	});
	const allActionValues = $derived.by(() => {
		const actions = new Set<Action>(
			Object.values(Action).filter((v): v is Action => typeof v === 'number')
		);
		for (const resource of resourceActions) {
			for (const metadata of resource.actionMetadata)
				actions.add(metadata.action);
		}
		return [...actions].sort((a, b) => Number(a) - Number(b));
	});

	// Permissions for role
	const rolePermissionsQuery = $derived(
		selectedRoleId !== null
			? createQuery(getRolePermissions, { roleId: selectedRoleId })
			: null
	);

	const serverPermissions = $derived(
		(rolePermissionsQuery?.data?.permissions ?? []) as Permission[]
	);

	// Merge server perms w/ pending
	const selectedRolePermissions = $derived.by(() => {
		// Desired state of roles
		const merged = new Map<string, Permission>();

		// Add server permissions
		for (const p of serverPermissions) {
			const key = `${p.resourceType}-${p.actionType}-${p.objectId ?? ''}`;
			merged.set(key, p);
		}

		// Remove keys marked for removal
		for (const key of pendingRemovals) {
			merged.delete(key);
		}

		// Override with pending changes
		for (const [key, p] of pendingPermissions) {
			merged.set(key, p);
		}
		return Array.from(merged.values());
	});

	// Get selected user
	const selectedUser = $derived(
		users.find((u) => u.id === selectedUserId) ?? null
	);

	// Mutations
	const setPermissionsMutation = createMutation(setRolePermissions, {
		onSuccess: () => {
			toast.success('Permissions saved', {
				description: 'Role permissions have been updated successfully.'
			});
			pendingPermissions = new Map();
			pendingRemovals = new Set();
			hasUnsavedChanges = false;
			void auth.refreshPermissions();
			queryClient.invalidateQueries({
				// Invalidate role permissions query
				predicate: (query) => {
					if (query.queryKey.length !== 2) return false;
					const queryData = query.queryKey[1] as { [key: string]: unknown };
					return (
						query.queryKey[0] === 'connect-query' &&
						queryData['methodName'] === 'GetRolePermissions'
					);
				}
			});
		},
		onError: (error: Error) => {
			toast.error('Failed to save permissions', {
				description: error.message
			});
		}
	});

	const updateUserMutation = createMutation(updateUser, {
		onSuccess: () => {
			toast.success('User updated', {
				description: 'User assignments have been updated successfully.'
			});
			void auth.refreshPermissions();
			queryClient.invalidateQueries({
				// Invalidate user list query
				predicate: (query) => {
					if (query.queryKey.length !== 2) return false;
					const queryData = query.queryKey[1] as { [key: string]: unknown };
					return (
						query.queryKey[0] === 'connect-query' &&
						(queryData['methodName'] === 'GetUserList' ||
							queryData['methodName'] === 'GetManyGroups' ||
							queryData['methodName'] === 'GetManyRoles')
					);
				}
			});
		},
		onError: (error: Error) => {
			toast.error('Failed to update user', {
				description: error.message
			});
		}
	});

	// Formatters
	function formatResourceName(resource: ResourceActions): string {
		return (
			resource.label || pluginRegistry.permissions.labelFor(resource.resource)
		);
	}

	function formatActionName(action: Action): string {
		return actionLabels.get(action) ?? `Action ${Number(action)}`;
	}

	// Matrix logic fns

	function getExplicitPermission(
		permissions: Permission[],
		resource: Resource,
		action: Action,
		objectId: string = ''
	): Permission | null {
		return (
			permissions.find(
				(p) =>
					p.resourceType === resource &&
					p.actionType === action &&
					(p.objectId ?? '') === objectId
			) ?? null
		);
	}

	function isCoveredBy(p: Permission, broader: Permission): boolean {
		const broaderObj = broader.objectId ?? '';
		const pObj = p.objectId ?? '';
		return (
			broader !== p &&
			(broader.resourceType === Resource.UNSPECIFIED ||
				broader.resourceType === p.resourceType) &&
			(broader.actionType === Action.UNSPECIFIED ||
				broader.actionType === p.actionType) &&
			(broaderObj === '' || broaderObj === pObj) &&
			(broader.resourceType !== p.resourceType ||
				broader.actionType !== p.actionType ||
				broaderObj !== pObj)
		);
	}

	function permissionScore(p: Permission): number {
		return (
			(p.objectId ? 4 : 0) +
			(p.actionType !== Action.UNSPECIFIED ? 2 : 0) +
			(p.resourceType !== Resource.UNSPECIFIED ? 1 : 0)
		);
	}

	function getPermissionState(
		permissions: Permission[],
		resource: Resource,
		action: Action,
		objectId: string = ''
	): 'allowed' | 'denied' | 'none' | 'inherited-allowed' | 'inherited-denied' {
		const explicit = getExplicitPermission(
			permissions,
			resource,
			action,
			objectId
		);

		if (explicit) {
			return explicit.isAllowed ? 'allowed' : 'denied';
		}

		// Find the most specific covering permission (mirrors OPA scoring)
		const cell = create(PermissionSchema, {
			resourceType: resource,
			actionType: action,
			objectId
		});
		let mostSpecific: Permission | null = null;
		let highestScore = -1;
		for (const p of permissions) {
			if (isCoveredBy(cell, p)) {
				const s = permissionScore(p);
				if (s > highestScore) {
					highestScore = s;
					mostSpecific = p;
				}
			}
		}

		if (mostSpecific) {
			return mostSpecific.isAllowed ? 'inherited-allowed' : 'inherited-denied';
		}

		return 'none';
	}

	function togglePermission(
		resource: Resource,
		action: Action,
		objectId: string = ''
	) {
		if (disableEdit || selectedRoleId === null) return;

		const key = `${resource}-${action}-${objectId}`;
		const current = getExplicitPermission(
			selectedRolePermissions,
			resource,
			action,
			objectId
		);

		const newPending = new Map(pendingPermissions);
		const newRemovals = new Set(pendingRemovals);

		const wireObjectId = objectId || undefined;
		if (!current) {
			// none -> allowed
			newPending.set(
				key,
				create(PermissionSchema, {
					resourceType: resource,
					actionType: action,
					objectId: wireObjectId,
					isAllowed: true
				})
			);
			newRemovals.delete(key);
		} else if (current.isAllowed) {
			// allowed -> denied
			newPending.set(
				key,
				create(PermissionSchema, {
					resourceType: resource,
					actionType: action,
					objectId: wireObjectId,
					isAllowed: false
				})
			);
			newRemovals.delete(key);
		} else {
			// denied -> none (mark)
			newPending.delete(key);
			newRemovals.add(key);
		}

		pendingPermissions = newPending;
		pendingRemovals = newRemovals;
		hasUnsavedChanges = true;
	}

	// Needed as removal mutates page state
	function removeObjectPermissions(resource: Resource, objectId: string) {
		if (selectedRoleId === null) return;

		const newPending = new Map(pendingPermissions);
		const newRemovals = new Set(pendingRemovals);

		for (const p of selectedRolePermissions) {
			if (p.resourceType === resource && (p.objectId ?? '') === objectId) {
				const key = `${p.resourceType}-${p.actionType}-${p.objectId ?? ''}`;
				newPending.delete(key);
				newRemovals.add(key);
			}
		}

		pendingPermissions = newPending;
		pendingRemovals = newRemovals;
		hasUnsavedChanges = true;
	}

	function savePermissions() {
		if (selectedRoleId === null) return;

		setPermissionsMutation.mutate({
			roleId: selectedRoleId,
			permissions: selectedRolePermissions
		});
	}

	let resetKey = $state(0);

	function discardChanges() {
		pendingPermissions = new Map();
		pendingRemovals = new Set();
		hasUnsavedChanges = false;
		resetKey++;
	}

	// Replaces the current role permissions with the content of the template - does not save
	function applyTemplate(template: PermissionTemplate) {
		if (selectedRoleId === null) return;

		const newPending = new Map<string, Permission>();
		const newRemovals = new Set<string>();

		for (const p of serverPermissions) {
			newRemovals.add(`${p.resourceType}-${p.actionType}-${p.objectId ?? ''}`);
		}

		for (const p of template.permissions) {
			const key = `${p.resourceType}-${p.actionType}-${p.objectId ?? ''}`;
			newPending.set(key, p);
			newRemovals.delete(key);
		}

		pendingPermissions = newPending;
		pendingRemovals = newRemovals;
		hasUnsavedChanges = true;
		toast.success(`Applied "${template.name}"`, {
			description: 'Review the changes and click Save to commit.'
		});
	}

	// Toggle group for user
	function toggleUserGroup(groupId: string) {
		if (disableUserEdit || !selectedUser) return;

		const currentGroups = [...selectedUser.groups];
		const index = currentGroups.findIndex((id) => id === groupId);

		if (index >= 0) {
			currentGroups.splice(index, 1);
		} else {
			currentGroups.push(groupId);
		}

		updateUserMutation.mutate({
			user: {
				...selectedUser,
				groups: currentGroups
			},
			updateMask: { paths: ['groups'] }
		});
	}

	function getCellClass(state: string): string {
		switch (state) {
			case 'allowed':
				return 'bg-green-500/20 text-green-700 dark:text-green-400 hover:bg-green-500/30 hover:ring-2 hover:ring-green-500/30';
			case 'denied':
				return 'bg-red-500/20 text-red-700 dark:text-red-400 hover:bg-red-500/30 hover:ring-2 hover:ring-red-500/30';
			case 'inherited-allowed':
				return 'bg-green-500/10 text-green-600/70 dark:text-green-400/70 hover:bg-green-500/20 border border-dashed border-green-500/30';
			case 'inherited-denied':
				return 'bg-red-500/10 text-red-600/70 dark:text-red-400/70 hover:bg-red-500/20 border border-dashed border-red-500/30';
			default:
				return 'bg-muted/30 text-muted-foreground/60 hover:bg-primary/10 hover:text-primary hover:ring-2 hover:ring-primary/30 border border-dashed border-muted-foreground/20';
		}
	}

	$effect(() => {
		// Reset pending changes when role changes
		if (selectedRoleId !== null) {
			pendingPermissions = new Map();
			pendingRemovals = new Set();
			hasUnsavedChanges = false;
		}
	});

	$effect(() => {
		// Select first role when data loads
		if (roles.length > 0 && selectedRoleId === null) {
			selectedRoleId = roles[0].id;
		}
	});

	$effect(() => {
		// Select first user when data loads
		if (users.length > 0 && selectedUserId === null) {
			selectedUserId = users[0].id;
		}
	});
</script>

{#snippet permissionCell(
	ra: ResourceActions,
	action: Action,
	objectId: string = ''
)}
	{@const hasAction =
		action == Action.UNSPECIFIED ||
		ra.actions.some((a) => Number(a) === Number(action))}
	{@const state = hasAction
		? getPermissionState(selectedRolePermissions, ra.resource, action, objectId)
		: 'unavailable'}
	<div class="px-3 py-2 text-center">
		{#if !hasAction}
			<span class="text-muted-foreground/30">-</span>
		{:else}
			<button
				class={cn(
					'mx-auto flex h-7 w-7 cursor-pointer items-center justify-center rounded',
					'transition-all duration-150 focus:ring-2 focus:ring-primary focus:ring-offset-1 focus:outline-none active:scale-95',
					getCellClass(state)
				)}
				onclick={() => togglePermission(ra.resource, action, objectId)}
				title="Click to cycle"
				disabled={disableEdit}
			>
				{#if state === 'allowed' || state === 'inherited-allowed'}
					<Check class="h-4 w-4" />
				{:else if state === 'denied' || state === 'inherited-denied'}
					<X class="h-4 w-4" />
				{:else}
					<Circle class="h-4 w-4" />
				{/if}
			</button>
		{/if}
	</div>
{/snippet}

<div class="container mx-auto max-w-full px-6 py-6">
	<Tabs.Root bind:value={activeTab} class="w-full">
		<Tabs.List class="mb-6">
			<Tabs.Trigger value="roles" class="gap-2">
				<Shield class="h-4 w-4" />
				Role Permissions
			</Tabs.Trigger>
			<Tabs.Trigger value="users" class="gap-2">
				<Users class="h-4 w-4" />
				User Assignments
			</Tabs.Trigger>
		</Tabs.List>

		<!-- Role Permissions Tab -->
		<Tabs.Content value="roles">
			<div class="grid grid-cols-[280px_1fr] gap-6">
				<!-- Role List -->
				<Card.Root class="h-fit">
					<Card.Header class="pb-3">
						<Card.Title class="flex items-center gap-2 text-sm font-medium">
							<Shield class="h-4 w-4" />
							Roles
						</Card.Title>
					</Card.Header>
					<Card.Content class="p-0">
						{#if rolesQuery.isLoading}
							<div class="space-y-2 p-4">
								{#each Array(5) as _}
									<Skeleton class="h-10 w-full" />
								{/each}
							</div>
						{:else if roles.length === 0}
							<p class="p-4 text-sm text-muted-foreground">No roles found</p>
						{:else}
							<div class="max-h-[calc(100vh-300px)] overflow-y-auto">
								{#each roles as role (role.id)}
									<button
										class={cn(
											'w-full px-4 py-3 text-left text-sm transition-colors hover:bg-muted/50',
											'border-b last:border-b-0',
											selectedRoleId === role.id && 'bg-muted'
										)}
										onclick={() => {
											if (hasUnsavedChanges) {
												if (
													confirm(
														'You have unsaved changes. Discard and switch roles?'
													)
												) {
													discardChanges();
													selectedRoleId = role.id;
												}
											} else {
												selectedRoleId = role.id;
											}
										}}
									>
										<div class="flex items-center justify-between">
											<span class="font-medium">{role.name}</span>
											{#if role.systemRole}
												<Badge variant="secondary" class="text-xs">System</Badge
												>
											{/if}
										</div>
										{#if role.description}
											<p class="mt-1 truncate text-xs text-muted-foreground">
												{role.description}
											</p>
										{/if}
									</button>
								{/each}
							</div>
						{/if}
					</Card.Content>
				</Card.Root>

				<!-- Matrix -->
				<Card.Root>
					<Card.Header class="pb-3">
						<div class="flex items-center justify-between gap-3">
							<Card.Title
								class="flex min-w-0 items-center gap-2 text-sm font-medium"
							>
								<KeyRound class="h-4 w-4 shrink-0" />
								<span>Permission Matrix</span>
								{#if selectedRoleId !== null}
									<span class="truncate font-normal text-muted-foreground">
										for {roles.find((r) => r.id === selectedRoleId)?.name ?? ''}
									</span>
								{/if}
							</Card.Title>
							{#if !disableEdit}
								<div class="flex shrink-0 items-center gap-2">
									{#if selectedRoleId !== null && permissionTemplates.length > 0}
										<DropdownMenu.Root>
											<DropdownMenu.Trigger>
												{#snippet child({ props })}
													<Button {...props} variant="outline" size="sm">
														<Sparkles class="mr-2 h-4 w-4" />
														Apply preset
													</Button>
												{/snippet}
											</DropdownMenu.Trigger>
											<DropdownMenu.Content
												align="end"
												sideOffset={6}
												class="w-88 p-1"
											>
												<DropdownMenu.Label class="px-2 py-1.5">
													<div class="text-sm font-semibold">
														Permission presets
													</div>
													<p class="text-xs font-normal text-muted-foreground">
														Replaces unsaved changes for this role.
													</p>
												</DropdownMenu.Label>
												<DropdownMenu.Separator />
												{#each permissionTemplates as template (template.id)}
													{@const TemplateIcon = template.icon}
													<DropdownMenu.Item
														class="items-start gap-3 px-2 py-2"
														onclick={() => applyTemplate(template)}
													>
														<TemplateIcon
															class="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground"
														/>
														<div class="min-w-0 flex-1">
															<div class="text-sm leading-tight font-medium">
																{template.name}
															</div>
															<div
																class="mt-0.5 text-xs leading-snug text-muted-foreground"
															>
																{template.description}
															</div>
														</div>
													</DropdownMenu.Item>
												{/each}
											</DropdownMenu.Content>
										</DropdownMenu.Root>
									{/if}
									{#if hasUnsavedChanges}
										<Badge variant="outline" class="text-amber-600">
											Unsaved changes
										</Badge>
										<Button variant="ghost" size="sm" onclick={discardChanges}>
											Discard
										</Button>
										<Button
											size="sm"
											onclick={savePermissions}
											disabled={setPermissionsMutation.isPending}
										>
											{#if setPermissionsMutation.isPending}
												<LoaderCircle class="mr-2 h-4 w-4 animate-spin" />
											{:else}
												<Save class="mr-2 h-4 w-4" />
											{/if}
											Save
										</Button>
									{/if}
								</div>
							{/if}
						</div>
					</Card.Header>
					<Card.Content>
						{#if resourcesQuery.isLoading || rolePermissionsQuery?.isLoading}
							<div class="space-y-2">
								{#each Array(8) as _}
									<Skeleton class="h-12 w-full" />
								{/each}
							</div>
						{:else if selectedRoleId === null}
							<p class="text-sm text-muted-foreground">
								Select a role to view and edit permissions
							</p>
						{:else}
							<div class="overflow-x-auto">
								<Accordion.Root type="multiple" class="w-full text-sm">
									<!-- Header row -->
									<div
										class="sticky top-0 z-10 grid border-b bg-muted/30"
										style="grid-template-columns: 1fr repeat({allActionValues.length}, minmax(60px, 80px));"
									>
										<div class="px-3 py-2 font-medium">Resource</div>
										{#each allActionValues as action}
											<div
												class="px-3 py-2 text-center font-medium whitespace-nowrap"
											>
												{formatActionName(action)}
											</div>
										{/each}
									</div>

									<!-- "All Resources" row -->
									{@const allResourcesRa = resourceActions[0]}
									{#if allResourcesRa}
										<div
											class="grid items-center border-b"
											style="grid-template-columns: 1fr repeat({allActionValues.length}, minmax(60px, 80px));"
										>
											<div class="px-3 py-2 font-medium">
												{formatResourceName(allResourcesRa)}
											</div>
											{#each allActionValues as action}
												{@render permissionCell(allResourcesRa, action)}
											{/each}
										</div>
									{/if}

									<!-- Resource rows -->
									{#each resourceActions.slice(1) as ra (ra.resource)}
										<Accordion.Item
											value={String(ra.resource)}
											class="border-b last:border-b-0"
										>
											<div
												class="grid items-center"
												style="grid-template-columns: 1fr repeat({allActionValues.length}, minmax(60px, 80px));"
											>
												<AccordionPrimitive.Trigger
													class="flex cursor-pointer items-center gap-2 px-3 py-2 text-sm font-medium [&[data-state=open]>svg:first-child]:rotate-90"
												>
													<ChevronRight
														class="h-4 w-4 shrink-0 transition-transform duration-200"
													/>
													{formatResourceName(ra)}
												</AccordionPrimitive.Trigger>
												{#each allActionValues as action}
													{@render permissionCell(ra, action)}
												{/each}
											</div>
											<Accordion.Content class="p-0">
												{#key resetKey}
													<ObjectPermissionRow
														resource={ra.resource}
														actions={ra.actions}
														allActions={allActionValues}
														permissions={selectedRolePermissions}
														onToggle={togglePermission}
														onRemoveObject={removeObjectPermissions}
														onDirty={() => (hasUnsavedChanges = true)}
														{getPermissionState}
														{getCellClass}
														disabled={disableEdit}
													/>
												{/key}
											</Accordion.Content>
										</Accordion.Item>
									{/each}
								</Accordion.Root>
							</div>

							<!-- Legend -->
							<div
								class="mt-4 flex flex-wrap items-center gap-4 border-t pt-4 text-xs"
							>
								<span class="font-medium text-muted-foreground">Legend:</span>
								<div class="flex items-center gap-1.5">
									<div
										class="flex h-5 w-5 items-center justify-center rounded bg-green-500/20 text-green-700 dark:text-green-400"
									>
										<Check class="h-3 w-3" />
									</div>
									<span>Allow</span>
								</div>
								<div class="flex items-center gap-1.5">
									<div
										class="flex h-5 w-5 items-center justify-center rounded bg-red-500/20 text-red-700 dark:text-red-400"
									>
										<X class="h-3 w-3" />
									</div>
									<span>Deny</span>
								</div>
								<div class="flex items-center gap-1.5">
									<div
										class="flex h-5 w-5 items-center justify-center rounded border border-dashed border-green-500/30 bg-green-500/10 text-green-600/70"
									>
										<Check class="h-3 w-3" />
									</div>
									/
									<div
										class="flex h-5 w-5 items-center justify-center rounded border border-dashed border-red-500/30 bg-red-500/10 dark:text-red-600/70"
									>
										<X class="h-3 w-3" />
									</div>
									<span>Inherited</span>
								</div>
								<div class="flex items-center gap-1.5">
									<div
										class="flex h-5 w-5 items-center justify-center rounded border border-dashed border-muted-foreground/20 bg-muted/30 text-muted-foreground/60"
									>
										<Circle class="h-3 w-3" />
									</div>
									<span>Unset</span>
								</div>
								<div class="flex items-center gap-1.5">
									<div
										class="flex h-5 w-5 items-center justify-center rounded border border-muted-foreground/10 bg-muted/20"
									>
										<span class="text-muted-foreground/30">-</span>
									</div>
									<span>Not Applicable</span>
								</div>
							</div>
						{/if}
					</Card.Content>
				</Card.Root>
			</div>
		</Tabs.Content>

		<!-- User Assignments Tab -->
		<Tabs.Content value="users">
			<div class="grid grid-cols-[280px_1fr] gap-6">
				<!-- User List -->
				<Card.Root class="h-fit">
					<Card.Header class="pb-3">
						<Card.Title class="flex items-center gap-2 text-sm font-medium">
							<Users class="h-4 w-4" />
							Users
						</Card.Title>
					</Card.Header>
					<Card.Content class="p-0">
						{#if usersQuery.isLoading}
							<div class="space-y-2 p-4">
								{#each Array(5) as _}
									<Skeleton class="h-10 w-full" />
								{/each}
							</div>
						{:else if users.length === 0}
							<p class="p-4 text-sm text-muted-foreground">No users found</p>
						{:else}
							<div class="max-h-[calc(100vh-300px)] overflow-y-auto">
								{#each users as user (user.id)}
									<button
										class={cn(
											'w-full px-4 py-3 text-left text-sm transition-colors hover:bg-muted/50',
											'border-b last:border-b-0',
											selectedUserId === user.id && 'bg-muted'
										)}
										onclick={() => (selectedUserId = user.id)}
									>
										<div class="flex items-center justify-between">
											<span class="font-medium">{user.username}</span>
											{#if user.disabled}
												<Badge variant="destructive" class="text-xs"
													>Disabled</Badge
												>
											{/if}
										</div>
										{#if user.firstName || user.lastName}
											<p class="mt-1 truncate text-xs text-muted-foreground">
												{user.firstName}
												{user.lastName}
											</p>
										{/if}
									</button>
								{/each}
							</div>
						{/if}
					</Card.Content>
				</Card.Root>

				<!-- User Details -->
				<div class="space-y-6">
					<!-- Groups Assignment Card -->
					<Card.Root>
						<Card.Header class="pb-3">
							<Card.Title class="flex items-center gap-2 text-sm font-medium">
								<UsersRound class="h-4 w-4" />
								Group Memberships
								{#if selectedUser}
									<span class="font-normal text-muted-foreground">
										for {selectedUser.username}
									</span>
								{/if}
							</Card.Title>
						</Card.Header>
						<Card.Content>
							{#if !selectedUser}
								<p class="text-sm text-muted-foreground">
									Select a user to manage group memberships
								</p>
							{:else if groupsQuery.isLoading}
								<div class="flex gap-2">
									{#each Array(3) as _}
										<Skeleton class="h-8 w-24" />
									{/each}
								</div>
							{:else if allGroups.length === 0}
								<p class="text-sm text-muted-foreground">No groups available</p>
							{:else}
								<div class="space-y-2">
									{#each allGroups as group (group.id)}
										{@const isMember = selectedUser.groups.includes(group.id)}
										<label
											class={cn(
												'flex cursor-pointer items-center gap-3 rounded-md border p-3 transition-colors',
												isMember
													? 'border-primary/50 bg-primary/5'
													: 'hover:bg-muted/50'
											)}
										>
											<Checkbox
												checked={isMember}
												onCheckedChange={() => toggleUserGroup(group.id)}
												disabled={updateUserMutation.isPending ||
													disableUserEdit}
											/>
											<div class="flex-1">
												<span class="font-medium">{group.name}</span>
												{#if group.description}
													<p class="text-xs text-muted-foreground">
														{group.description}
													</p>
												{/if}
											</div>
										</label>
									{/each}
								</div>
							{/if}
						</Card.Content>
					</Card.Root>
				</div>
			</div>
		</Tabs.Content>
	</Tabs.Root>
</div>
