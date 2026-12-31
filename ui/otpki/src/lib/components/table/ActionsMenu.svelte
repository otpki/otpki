<script lang="ts">
	import { ChevronDown } from '@lucide/svelte';

	import { Button } from '#lib/components/shadcn/ui/button';
	import * as DropdownMenu from '#lib/components/shadcn/ui/dropdown-menu';
	import { resolve } from '$app/paths';

	export interface ActionItem {
		label: string;
		href?: string;
		onclick?: () => void;
	}

	// First item is the primary button, rest go in the dropdown
	let { items }: { items: ActionItem[] } = $props();

	const primary = $derived(items.at(0));
	const menuItems = $derived(items.slice(1));
	let group = $state<HTMLDivElement | null>(null);
</script>

{#if primary}
	<div
		bind:this={group}
		role="group"
		class="inline-flex items-stretch rounded-md shadow-xs"
	>
		<Button
			href={primary.href}
			onclick={primary.onclick}
			class="shadow-none focus-visible:z-10 {menuItems.length
				? 'rounded-r-none'
				: ''}"
		>
			{primary.label}
		</Button>
		{#if menuItems.length}
			<DropdownMenu.Root>
				<DropdownMenu.Trigger>
					{#snippet child({ props })}
						<Button
							{...props}
							size="icon"
							aria-label="More actions"
							class="rounded-l-none border-l border-primary-foreground/20 shadow-none focus-visible:z-10 data-[state=open]:bg-primary/90 [&_svg]:transition-transform [&_svg]:duration-150 data-[state=open]:[&_svg]:rotate-180"
						>
							<ChevronDown class="size-4" />
						</Button>
					{/snippet}
				</DropdownMenu.Trigger>
				<DropdownMenu.Content
					customAnchor={group}
					align="end"
					sideOffset={4}
					class="min-w-(--bits-dropdown-menu-anchor-width)"
				>
					{#each menuItems as item (item.label)}
						{#if item.href}
							<DropdownMenu.Item>
								{#snippet child({ props })}
									<a {...props} href={resolve(item.href!)}>{item.label}</a>
								{/snippet}
							</DropdownMenu.Item>
						{:else}
							<DropdownMenu.Item onclick={item.onclick}>
								{item.label}
							</DropdownMenu.Item>
						{/if}
					{/each}
				</DropdownMenu.Content>
			</DropdownMenu.Root>
		{/if}
	</div>
{/if}
