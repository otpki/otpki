<script lang="ts">
	import '../app.css';

	import { QueryClient, QueryClientProvider } from '@tanstack/svelte-query';
	import { SvelteQueryDevtools } from '@tanstack/svelte-query-devtools';

	import AppSidebar from '#lib/components/nav/AppSidebar.svelte';
	import PageFooter from '#lib/components/page/PageFooter.svelte';
	import PageHeader from '#lib/components/page/PageHeader.svelte';
	import * as Sidebar from '#lib/components/shadcn/ui/sidebar';
	import { Toaster } from '#lib/components/shadcn/ui/sonner';
	import { pluginRegistry } from '#lib/plugins/compiled';
	import { setAuthContext } from '#lib/stores/auth.svelte';
	import { setHeaderContext } from '#lib/stores/header.svelte';
	import { setInstanceContext } from '#lib/stores/instance.svelte';
	import { setPreferencesContext } from '#lib/stores/preferences.svelte';
	import { findNavRequirements } from '#lib/types/navigation/navbar';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	import type { LayoutProps } from './$types';

	let { children, data }: LayoutProps = $props();
	const queryClient = new QueryClient({
		defaultOptions: {
			queries: {
				staleTime: 5 * 60 * 1000,
				retry: 1
			}
		}
	});

	const headerState = setHeaderContext();
	const instance = setInstanceContext(data.instance);
	const authState = setAuthContext(instance.authEnabled);
	const prefs = setPreferencesContext();

	$effect(() => {
		const mql = matchMedia('(prefers-color-scheme: dark)');
		const apply = () => {
			const t = prefs.get('theme');
			const dark = t === 'dark' || (t === 'system' && mql.matches);
			document.documentElement.classList.toggle('dark', dark);
			document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
		};
		apply();
		mql.addEventListener('change', apply);
		return () => mql.removeEventListener('change', apply);
	});

	const isLoginRoute = $derived(page.url.pathname === resolve('login'));

	// Show full app layout when auth is disabled or resolved and user is authd
	const showProtectedLayout = $derived(
		!authState.loading && (!authState.enabled || authState.authenticated)
	);

	const routeRequirements = $derived(
		findNavRequirements(page.url.pathname) ??
			pluginRegistry.navigation.requirementsForPath(page.url.pathname)
	);
	const routeAllowed = $derived(
		instance.pathAllowed(page.url.pathname) &&
			(!routeRequirements ||
				routeRequirements.some(([r, a]) => authState.can(r, a)))
	);

	// Redirect to login if auth is enabled and user is not authenticated
	$effect(() => {
		if (
			!authState.loading &&
			authState.enabled &&
			!authState.authenticated &&
			!isLoginRoute
		) {
			const returnTo = page.url.pathname + page.url.search + page.url.hash;
			const loginUrl =
				resolve('login') + '?returnTo=' + encodeURIComponent(returnTo);

			// eslint-disable-next-line svelte/no-navigation-without-resolve
			goto(loginUrl);
		}
	});
</script>

<QueryClientProvider client={queryClient}>
	<div class="relative overflow-hidden">
		<div class="flex h-screen flex-col">
			{#if showProtectedLayout}
				<Sidebar.Provider>
					<AppSidebar />
					<div class="flex flex-1 flex-col overflow-hidden">
						<PageHeader titleHeader={headerState.title} />

						<main class="flex-1 overflow-auto">
							{#if routeAllowed}
								{@render children?.()}
							{:else}
								<div
									class="flex h-full flex-col items-center justify-center gap-2 p-8 text-center"
								>
									<h2 class="text-xl font-semibold">Access denied</h2>
									<p class="text-sm text-muted-foreground">
										You don't have permission to view this page.
									</p>
								</div>
							{/if}
						</main>
						<PageFooter />
					</div>
				</Sidebar.Provider>
			{:else if isLoginRoute}
				<main class="flex-1 overflow-auto">
					{@render children?.()}
				</main>
			{:else}
				<!-- auth still resolving or login redirect pending — never render
					protected content in this state -->
				<div class="flex flex-1 items-center justify-center">
					<div
						class="h-6 w-6 animate-spin rounded-full border-2 border-current border-t-transparent text-muted-foreground"
					></div>
				</div>
			{/if}
		</div>
		<SvelteQueryDevtools />
	</div>
	<Toaster position="bottom-right" richColors closeButton />
</QueryClientProvider>
