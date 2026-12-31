<script lang="ts">
	/* eslint-disable svelte/no-navigation-without-resolve */
	import { Puzzle } from '@lucide/svelte';
	import type { Component } from 'svelte';

	import * as Collapsible from '#lib/components/shadcn/ui/collapsible';
	import * as DropdownMenu from '#lib/components/shadcn/ui/dropdown-menu';
	import * as Sidebar from '#lib/components/shadcn/ui/sidebar';
	import { IsMobile } from '#lib/hooks/is-mobile.svelte';
	import { pluginRegistry } from '#lib/plugins/compiled';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import { getInstanceContext } from '#lib/stores/instance.svelte';
	import {
		DEFAULT_NAV_SERVICES,
		items,
		type NavItem,
		type NavItemData
	} from '#lib/types/navigation/navbar';
	import { asset, resolve } from '$app/paths';
	import type { Path } from '$app/types';

	const auth = getAuthContext();
	const instance = getInstanceContext();

	function isVisible(item: NavItemData): boolean {
		if (item.visible && !item.visible({ plugins: pluginRegistry }))
			return false;
		if (!instance.allows(item.services ?? DEFAULT_NAV_SERVICES)) return false;
		if (!item.requires || item.requires.length === 0) return true;
		return item.requires.some(([r, a]) => auth.can(r, a));
	}

	const allItems: NavItem[] = $derived.by(() => {
		const base: NavItem[] = items.map((item) => ({
			...item,
			children: item.children ? [...item.children] : undefined
		}));
		for (const contribution of pluginRegistry.navigation.values()) {
			const child: NavItemData = {
				title: contribution.label,
				icon: Puzzle,
				url: [contribution.href as Path],
				requires: contribution.requires as NavItemData['requires'],
				services: contribution.services
			};
			const existing = base.find(
				(item) => item.title === contribution.parentGroup
			);
			if (existing) {
				if (!existing.children) existing.children = [];
				existing.children.push(child);
			} else {
				base.push({
					title: contribution.parentGroup,
					icon: Puzzle,
					children: [child]
				});
			}
		}
		// Filter by current user's permissions.
		return base
			.map((item) => {
				if (item.children) {
					const kids = item.children.filter(isVisible);
					return { ...item, children: kids };
				}
				return item;
			})
			.filter((item) => {
				if (item.children) {
					return (
						(item.visible?.({ plugins: pluginRegistry }) ?? true) &&
						item.children.length > 0
					);
				}
				return isVisible(item);
			});
	});

	// Create state objects for each item's collapsible state
	const menuItemStates = $state(new Map());

	const isMobile = $derived(new IsMobile());

	function resolveDefault(route?: NavItemData['url']): string {
		return route ? resolve(route[0]) : resolve('/');
	}
</script>

{#if isMobile.current}
	<nav
		class="fixed right-0 bottom-0 left-0 z-50 border-t bg-background/95 backdrop-blur supports-backdrop-filter:bg-background/60"
	>
		<div
			class="flex h-16 flex-row items-center justify-between overflow-x-scroll px-2 text-center"
		>
			{#each allItems as item (item.title)}
				{#if item.children?.length}
					<DropdownMenu.Root>
						<DropdownMenu.Trigger>
							<div
								class="w- flex flex-1 flex-col items-center justify-center gap-1 rounded-lg p-2 text-xs transition-colors hover:bg-accent hover:text-accent-foreground"
							>
								<item.icon class="size-5" />
								<span class="text-[10px]">{item.title}</span>
							</div>
						</DropdownMenu.Trigger>
						<DropdownMenu.Content side="top" align="end">
							{#each item.children as c (c.title)}
								<DropdownMenu.Item>
									<a
										href={resolveDefault(c.url)}
										class="w- flex flex-1 flex-col items-center justify-center gap-1 rounded-lg p-2 text-xs transition-colors hover:bg-accent hover:text-accent-foreground"
									>
										<c.icon class="size-5" />
										<span class="text-[10px]">{c.title}</span>
									</a>
								</DropdownMenu.Item>
							{/each}
						</DropdownMenu.Content>
					</DropdownMenu.Root>
				{:else}
					<a
						href={resolveDefault(item.url)}
						class="w- flex flex-1 flex-col items-center justify-center gap-1 rounded-lg p-2 text-xs transition-colors hover:bg-accent hover:text-accent-foreground"
					>
						<item.icon class="size-5" />
						<span class="text-[10px]">{item.title}</span>
					</a>
				{/if}
			{/each}
		</div>
	</nav>
{:else}
	<Sidebar.Root collapsible="icon">
		<Sidebar.Header>
			<!-- OT* PKI LOGO -->
			<div class="flex items-center justify-center pt-4">
				<img
					src={asset('assets/OTPKI-color.svg')}
					alt="OmniTrust PKI"
					class="hidden h-8 object-contain transition-opacity duration-200 group-data-[state=expanded]:block"
				/>
				<img
					src={asset('assets/ot-icon-color.svg')}
					alt="OmniTrust PKI"
					class="h-8 w-8 shrink-0 object-contain transition-opacity duration-200 group-data-[state=expanded]:hidden"
				/>
			</div>
		</Sidebar.Header>
		<Sidebar.Content class="scrollbar-none flex flex-col">
			<Sidebar.Group class="flex-1">
				<Collapsible.Root class="group/collapsible">
					<Sidebar.GroupContent>
						<Sidebar.Menu>
							<Sidebar.Separator />
							{#each allItems as item (item.title)}
								{#if item.children?.length}
									<Sidebar.MenuItem
										class="p-2 pl-0 group-data-[collapsible=icon]:relative"
									>
										<!-- COLLAPSED STATE -->
										<DropdownMenu.Root>
											<DropdownMenu.Trigger
												class="w-full group-data-[collapsible=offcanvas]:hidden group-data-[state=expanded]:hidden"
											>
												<Sidebar.MenuButton>
													{#snippet child({ props })}
														<div {...props}>
															<item.icon class="size-4 shrink-0" />
														</div>
													{/snippet}
												</Sidebar.MenuButton>
											</DropdownMenu.Trigger>
											<DropdownMenu.Content
												side="right"
												align="start"
												class="w-48"
											>
												<DropdownMenu.Label>{item.title}</DropdownMenu.Label>
												<DropdownMenu.Separator />
												{#each item.children as c (c.title)}
													<DropdownMenu.Item>
														<a
															href={resolveDefault(c.url)}
															class="flex w-full items-center gap-2"
														>
															{#if c.icon}
																<c.icon class="size-4 shrink-0" />
															{/if}
															<span>{c.title}</span>
														</a>
													</DropdownMenu.Item>
												{/each}
											</DropdownMenu.Content>
										</DropdownMenu.Root>

										<!-- EXPANDED STATE -->
										<Collapsible.Root
											open={menuItemStates.get(item.title)}
											onOpenChange={(open) =>
												menuItemStates.set(item.title, open)}
											class="group-data-[collapsible=icon]:hidden"
										>
											<Collapsible.Trigger class="w-full">
												<Sidebar.MenuButton>
													{#snippet child({ props })}
														{#if item.component}
															{@const Comp = item.component as Component<
																Record<string, unknown>
															>}
															<Comp {...props} />
														{:else}
															<div {...props}>
																<item.icon class="size-4 shrink-0" />
																<span
																	class="truncate group-data-[collapsible=icon]:hidden"
																	>{item.title}</span
																>
															</div>
														{/if}
													{/snippet}
												</Sidebar.MenuButton>
											</Collapsible.Trigger>
											<Collapsible.Content>
												<Sidebar.MenuSub>
													{#each item.children as c (c.title)}
														<Sidebar.MenuSubItem>
															<Sidebar.MenuButton>
																{#snippet child({ props })}
																	{#if c.component}
																		{@const Comp = c.component as Component<
																			Record<string, unknown>
																		>}
																		<Comp {...props} />
																	{:else}
																		<a href={resolveDefault(c.url)} {...props}>
																			<c.icon class="size-4 shrink-0" />
																			<span
																				class="truncate group-data-[collapsible=icon]:hidden"
																				>{c.title}</span
																			>
																		</a>
																	{/if}
																{/snippet}
															</Sidebar.MenuButton>
														</Sidebar.MenuSubItem>
													{/each}
												</Sidebar.MenuSub>
											</Collapsible.Content>
										</Collapsible.Root>
									</Sidebar.MenuItem>
								{:else}
									<Sidebar.MenuItem class="p-2 pl-0">
										<Sidebar.MenuButton>
											{#snippet child({ props })}
												{#if item.component}
													{@const Comp = item.component as Component<
														Record<string, unknown>
													>}
													<Comp {...props} />
												{:else}
													<a href={resolveDefault(item.url)} {...props}>
														<item.icon class="size-4 shrink-0" />
														<span
															class="truncate group-data-[collapsible=icon]:hidden"
															>{item.title}</span
														>
													</a>
												{/if}
											{/snippet}
										</Sidebar.MenuButton>
									</Sidebar.MenuItem>
								{/if}
							{/each}
						</Sidebar.Menu>
					</Sidebar.GroupContent>
				</Collapsible.Root>
			</Sidebar.Group>
		</Sidebar.Content>
		<Sidebar.Footer class="group-data-[collapsible=icon]:justify-center">
			<Sidebar.Separator class="-mb-2" />
			<div
				class="flex w-full p-2 group-data-[collapsible=icon]:justify-center group-data-[state=expanded]:justify-end"
			>
				<Sidebar.Trigger />
			</div>
		</Sidebar.Footer>
		<Sidebar.Rail />
	</Sidebar.Root>
{/if}
