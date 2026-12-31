<script lang="ts">
	import { ChevronDown, LogOut, SlidersHorizontal } from '@lucide/svelte';

	import { Button } from '#lib/components/shadcn/ui/button';
	import * as DropdownMenu from '#lib/components/shadcn/ui/dropdown-menu';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';

	const { titleHeader = '' } = $props();

	const auth = getAuthContext();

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

<div
	class="stick background top-0 z-10 flex items-center justify-between border-b p-4"
>
	<h1
		class="scroll-m-20 text-2xl font-extrabold tracking-tight opacity-50 lg:text-5xl"
	>
		{titleHeader}
	</h1>

	{#if auth.authenticated && auth.user}
		<DropdownMenu.Root>
			<DropdownMenu.Trigger>
				{#snippet child({ props })}
					<Button
						variant="ghost"
						class="flex items-center gap-2 rounded-full py-1.5 pr-3 pl-1.5"
						{...props}
					>
						<span
							class="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-primary text-xs font-semibold text-primary-foreground"
						>
							{initials}
						</span>
						<span class="hidden text-sm font-medium sm:inline">
							{displayName}
						</span>
						<ChevronDown class="hidden h-3.5 w-3.5 opacity-50 sm:block" />
					</Button>
				{/snippet}
			</DropdownMenu.Trigger>
			<DropdownMenu.Content align="end" class="w-64">
				<div class="flex items-center gap-3 px-3 py-3">
					<span
						class="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-primary text-sm font-semibold text-primary-foreground"
					>
						{initials}
					</span>
					<div class="flex min-w-0 flex-col gap-0.5">
						<p class="truncate text-sm font-medium">{displayName}</p>
						{#if auth.user.email}
							<button
								class="cursor-pointer text-xs text-muted-foreground underline-offset-2 hover:text-foreground hover:underline"
								onclick={() =>
									goto(
										resolve(
											`auth/users?col=email&op=EQUALS&val=${encodeURIComponent(auth.user!.email)}`
										)
									)}>{auth.user.email}</button
							>
						{/if}
					</div>
				</div>

				<DropdownMenu.Separator />
				<DropdownMenu.Item
					onclick={() => goto(resolve('settings/preferences'))}
				>
					<SlidersHorizontal class="mr-2 h-4 w-4" />
					<span>Preferences</span>
				</DropdownMenu.Item>
				<DropdownMenu.Separator />
				<DropdownMenu.Item onclick={() => auth.logout()} variant="destructive">
					<LogOut class="mr-2 h-4 w-4" />
					<span>Sign out</span>
				</DropdownMenu.Item>
			</DropdownMenu.Content>
		</DropdownMenu.Root>
	{/if}
</div>
