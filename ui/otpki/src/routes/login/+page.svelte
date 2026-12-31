<script lang="ts">
	import { LogIn } from '@lucide/svelte';

	import { Button } from '#lib/components/shadcn/ui/button';
	import {
		Card,
		CardContent,
		CardDescription,
		CardHeader,
		CardTitle
	} from '#lib/components/shadcn/ui/card';
	import * as Select from '#lib/components/shadcn/ui/select';
	import { Skeleton } from '#lib/components/shadcn/ui/skeleton';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import { goto } from '$app/navigation';
	import { asset, resolve } from '$app/paths';
	import { page } from '$app/state';

	setHeaderTitle('Login');

	const auth = getAuthContext();

	let selectedProvider = $state<string>('');

	$effect(() => {
		if (!auth.loading && auth.providerNames.length > 0 && !selectedProvider) {
			selectedProvider = auth.providerNames[0];
		}
	});

	const returnTo = $derived(page.url.searchParams.get('returnTo'));

	$effect(() => {
		if (!auth.loading && auth.authenticated) {
			if (returnTo) {
				const url = new URL(returnTo, window.location.href);
				// Only allow same-origin redirects to prevent open-redirect abuse.
				if (url.origin === window.location.origin) {
					const target = url.pathname + url.search + url.hash;
					// eslint-disable-next-line svelte/no-navigation-without-resolve
					goto(target);
				}
			} else {
				goto(resolve('/'));
			}
		}
	});

	const errorParam = $derived(page.url.searchParams.get('error'));
	const errorMessages: Record<string, string> = {
		auth_failed: 'Authentication failed. Please try again.',
		session_expired: 'Your login session expired. Please try again.',
		provider_not_found: 'That sign-in provider is not available.',
		invalid_request: 'The sign-in request was invalid. Please try again.',
		not_authenticated: 'You are not signed in.'
	};

	const errorMessage = $derived(
		errorParam
			? (errorMessages[errorParam] ?? `Authentication error: ${errorParam}`)
			: null
	);

	const multipleProviders = $derived(auth.providerNames.length > 1);
</script>

<div class="flex min-h-[80vh] items-center justify-center p-4">
	<Card class="w-full max-w-md">
		<CardHeader class="text-center">
			<div class="mx-auto mb-4 flex h-20 w-20 items-center justify-center">
				<img
					src={asset('assets/ot-icon-color.svg')}
					alt="OT-PKI"
					class="h-16"
				/>
			</div>
			<CardTitle class="text-2xl">Welcome to OT-PKI</CardTitle>
			<CardDescription
				>Sign in to access the PKI management console</CardDescription
			>
		</CardHeader>
		<CardContent class="flex flex-col gap-4">
			{#if auth.loading}
				<Skeleton class="h-10 w-full" />
			{:else if auth.enabled}
				<div class="flex items-center gap-2">
					{#if multipleProviders}
						<Select.Root type="single" bind:value={selectedProvider}>
							<Select.Trigger class="min-w-0 flex-1">
								{selectedProvider || 'Select provider'}
							</Select.Trigger>
							<Select.Content>
								{#each auth.providerNames as name (name)}
									<Select.Item value={name}>{name}</Select.Item>
								{/each}
							</Select.Content>
						</Select.Root>
					{/if}
					<Button
						onclick={() =>
							auth.login(selectedProvider, returnTo || resolve('/'))}
						class={multipleProviders ? '' : 'w-full'}
						size="lg"
					>
						<LogIn class="mr-2 h-4 w-4" />
						Sign in with SSO
					</Button>
				</div>
			{:else}
				<div class="rounded-md bg-muted p-4 text-center">
					<p class="text-sm text-muted-foreground">
						Authentication is not configured. Contact your administrator.
					</p>
				</div>
			{/if}

			{#if errorMessage}
				<div class="rounded-md bg-destructive/10 p-3 text-center">
					<p class="text-sm text-destructive">{errorMessage}</p>
				</div>
			{/if}

			{#if auth.error}
				<div class="rounded-md bg-destructive/10 p-3 text-center">
					<p class="text-sm text-destructive">{auth.error}</p>
				</div>
			{/if}
		</CardContent>
	</Card>
</div>
