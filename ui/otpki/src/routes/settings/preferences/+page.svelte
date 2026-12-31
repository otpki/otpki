<script lang="ts">
	import { KeyRound, Mail, Shield, UsersRound } from '@lucide/svelte';
	import * as _ from 'lodash-es';

	import { Badge } from '#lib/components/shadcn/ui/badge';
	import { Label } from '#lib/components/shadcn/ui/label';
	import * as Select from '#lib/components/shadcn/ui/select';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import {
		getPreferencesContext,
		type Preferences
	} from '#lib/stores/preferences.svelte';

	setHeaderTitle('Settings');

	const auth = getAuthContext();
	const prefs = getPreferencesContext();

	const displayName = $derived(
		auth.user
			? auth.user.firstName && auth.user.lastName
				? `${auth.user.firstName} ${auth.user.lastName}`
				: auth.user.username || auth.user.email
			: ''
	);

	const initials = $derived(
		auth.user
			? auth.user.firstName && auth.user.lastName
				? `${auth.user.firstName[0]}${auth.user.lastName[0]}`.toUpperCase()
				: (auth.user.username?.[0] ?? auth.user.email?.[0] ?? '?').toUpperCase()
			: '?'
	);
</script>

<div class="mx-auto w-full max-w-3xl space-y-8 p-6">
	<header class="space-y-1">
		<h1 class="text-2xl font-semibold tracking-tight">Preferences</h1>
		<p class="text-sm text-muted-foreground">Configure your user experience</p>
	</header>

	{#if auth.user}
		<section
			class="flex flex-col items-center gap-5 rounded-xl border bg-muted/30 p-6 text-center sm:flex-row sm:items-center sm:gap-6 sm:p-8 sm:text-left"
		>
			<span
				aria-hidden="true"
				class="flex h-24 w-24 shrink-0 items-center justify-center rounded-full bg-primary text-3xl font-semibold text-primary-foreground shadow-sm ring-4 ring-background"
			>
				{initials}
			</span>
			<div class="min-w-0 flex-1 space-y-2">
				<div class="space-y-0.5">
					<h2 class="truncate text-xl font-semibold tracking-tight">
						{displayName}
					</h2>
					{#if auth.user.username && displayName !== auth.user.username}
						<p class="truncate text-sm text-muted-foreground">
							@{auth.user.username}
						</p>
					{/if}
				</div>
				<div
					class="flex flex-wrap items-center justify-center gap-x-4 gap-y-1.5 text-sm text-muted-foreground sm:justify-start"
				>
					{#if auth.user.email}
						<span class="inline-flex items-center gap-1.5">
							<Mail class="h-3.5 w-3.5" />
							<span class="truncate">{auth.user.email}</span>
						</span>
					{/if}
					{#if auth.user.roles?.length}
						<span class="inline-flex items-center gap-1.5">
							<Shield class="h-3.5 w-3.5" />
							{auth.user.roles.length}
							{auth.user.roles.length === 1 ? 'role' : 'roles'}
						</span>
					{/if}
					{#if auth.user.groups?.length}
						<span class="inline-flex items-center gap-1.5">
							<UsersRound class="h-3.5 w-3.5" />
							{auth.user.groups.length}
							{auth.user.groups.length === 1 ? 'group' : 'groups'}
						</span>
					{/if}
				</div>
				{#if auth.user.oidcIssuer}
					<div class="flex flex-wrap justify-center gap-1.5 sm:justify-start">
						<Badge variant="secondary" class="max-w-full gap-1">
							<KeyRound class="h-3 w-3 shrink-0" />
							<span class="truncate" title={auth.user.oidcIssuer}>
								SSO · {auth.user.oidcIssuer}
							</span>
						</Badge>
					</div>
				{/if}
			</div>
		</section>
	{/if}

	<section class="space-y-3">
		<div class="space-y-0.5">
			<h2 class="text-sm font-semibold">Appearance</h2>
			<p class="text-xs text-muted-foreground">Customize how the app looks</p>
		</div>
		<div class="divide-y divide-border/50 rounded-lg border">
			<div class="flex items-center justify-between gap-6 px-4 py-4">
				<div class="min-w-0 space-y-0.5">
					<Label for="theme" class="text-sm font-medium">Theme</Label>
					<p class="text-xs text-muted-foreground">
						Light, dark, or system default
					</p>
				</div>
				<Select.Root
					type="single"
					value={prefs.get('theme')}
					onValueChange={(v) => prefs.set('theme', v as Preferences['theme'])}
				>
					<Select.Trigger class="w-36" id="theme">
						<span class="truncate">{prefs.getLabel('theme')}</span>
					</Select.Trigger>
					<Select.Content>
						{#each prefs.choices('theme') as value (value)}
							<Select.Item {value}>
								{_.startCase(value)}
							</Select.Item>
						{/each}
					</Select.Content>
				</Select.Root>
			</div>
		</div>
	</section>
</div>
