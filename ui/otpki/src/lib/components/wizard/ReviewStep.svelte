<script lang="ts">
	import { Check, ExternalLink, Minus } from '@lucide/svelte';

	import { Badge } from '#lib/components/shadcn/ui/badge';
	import { Button } from '#lib/components/shadcn/ui/button';
	import * as Card from '#lib/components/shadcn/ui/card';
	import { getEntity } from '#lib/entities';
	import type { WizardState } from '#lib/stores/wizard.svelte';
	import type { EntityWizardStep, WizardDefinition } from '#lib/types/wizard';
	import { cn } from '#lib/utils/shadcn';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import type { Path } from '$app/types';

	interface Props {
		def: WizardDefinition;
		wizard: WizardState;
	}

	let { def, wizard }: Props = $props();

	const ctx = $derived(wizard.context);
	const rows = $derived(
		def.steps
			.filter(
				(step): step is EntityWizardStep =>
					step.kind === 'entity' && (step.requires?.(ctx) ?? true)
			)
			.map((step) => ({
				step,
				entity: getEntity(step.entity),
				result: wizard.resultFor(step.id)
			}))
	);

	const pendingCount = $derived(rows.filter((row) => !row.result).length);

	const statusLabel: Record<string, string> = {
		created: 'Created',
		existing: 'Selected',
		skipped: 'Skipped',
		done: 'Done'
	};
</script>

<Card.Root class="mx-auto my-8 max-w-4xl py-0 shadow-lg">
	<div
		class="border-b bg-linear-to-br from-primary/5 via-background to-muted/10 px-4 py-4"
	>
		<h2 class="text-xl font-bold tracking-tight text-foreground">
			{wizard.steps.find((s) => s.kind === 'review')?.title ?? 'Review'}
		</h2>
		<p class="mt-2 max-w-2xl text-sm text-muted-foreground">
			{#if pendingCount > 0}
				{pendingCount} step{pendingCount === 1 ? ' is' : 's are'} still incomplete
				— jump back to {pendingCount === 1 ? 'it' : 'them'} from the step list, or
				finish anyway.
			{:else}
				Your PKI is set up. Revisit this wizard any time to reuse or extend
				these resources.
			{/if}
		</p>
	</div>
	<Card.Content class="p-0">
		<ul class="divide-y">
			{#each rows as { step, entity, result } (step.id)}
				{@const status = result?.status ?? 'pending'}
				<!-- editRoute output is already resolved; listRoute is a raw path -->
				{@const href =
					result?.entityId && entity.editRoute
						? entity.editRoute(result.entityId)
						: resolve(entity.listRoute as Path)}
				<li class="flex items-center gap-3 px-6 py-3">
					<span
						class={cn(
							'flex h-6 w-6 shrink-0 items-center justify-center rounded-full',
							status === 'created' || status === 'existing'
								? 'bg-primary/10 text-primary'
								: 'bg-muted text-muted-foreground'
						)}
					>
						{#if status === 'skipped' || status === 'pending'}
							<Minus class="h-3.5 w-3.5" />
						{:else}
							<Check class="h-3.5 w-3.5" />
						{/if}
					</span>
					<div class="min-w-0 flex-1">
						<div class="truncate text-sm font-medium">{step.title}</div>
						{#if result?.label}
							<div class="truncate text-xs text-muted-foreground">
								{result.label}
							</div>
						{/if}
					</div>
					<Badge
						variant={status === 'pending' ? 'outline' : 'secondary'}
						class="shrink-0"
					>
						{statusLabel[status] ?? 'Pending'}
					</Badge>
					{#if status !== 'pending' && status !== 'skipped'}
						<!-- eslint-disable svelte/no-navigation-without-resolve -- href is already resolved above via resolve() or resolved editRoute output -->
						<a
							{href}
							class="shrink-0 text-muted-foreground transition-colors hover:text-foreground"
							title="Open {entity.entityName}"
						>
							<ExternalLink class="h-4 w-4" />
						</a>
						<!-- eslint-enable svelte/no-navigation-without-resolve -->
					{/if}
				</li>
			{/each}
		</ul>
	</Card.Content>
	<Card.Footer class="flex justify-between px-4 py-4">
		<Button variant="outline" onclick={() => wizard.reset()}>Start over</Button>
		<Button onclick={() => goto(resolve('/'))}>Finish</Button>
	</Card.Footer>
</Card.Root>
