<script lang="ts">
	import {
		Check,
		ChevronRight,
		Minus,
		RotateCcw,
		SkipForward
	} from '@lucide/svelte';

	import { Button } from '#lib/components/shadcn/ui/button';
	import { WizardState } from '#lib/stores/wizard.svelte';
	import type { WizardDefinition } from '#lib/types/wizard';
	import { cn } from '#lib/utils/shadcn';

	import ChoiceStep from './ChoiceStep.svelte';
	import EntityStep from './EntityStep.svelte';
	import InfoStep from './InfoStep.svelte';
	import ReviewStep from './ReviewStep.svelte';

	interface Props {
		def: WizardDefinition;
	}

	let { def }: Props = $props();

	const wizard = new WizardState(def);
	const step = $derived(wizard.currentStep);

	let rootEl: HTMLDivElement | undefined;

	// Step content remounts via {#key step.id} while the scrollable <main>
	// keeps its offset, so reset it to the top on every step change.
	$effect(() => {
		void wizard.stepIndex;
		rootEl?.closest('main')?.scrollTo({ top: 0, behavior: 'smooth' });
	});
</script>

<div bind:this={rootEl} class="mx-auto flex max-w-7xl gap-6 px-4 py-6">
	<aside class="hidden w-72 shrink-0 md:block">
		<div class="sticky top-6 space-y-4">
			<div>
				<h1 class="text-lg font-bold tracking-tight">{def.title}</h1>
				{#if def.description}
					<p class="mt-1 text-sm text-muted-foreground">{def.description}</p>
				{/if}
			</div>

			<nav class="space-y-1">
				{#each wizard.steps as s, i (s.id)}
					{@const result = wizard.resultFor(s.id)}
					{@const status = result?.status ?? 'pending'}
					<button
						type="button"
						onclick={() => wizard.goTo(i)}
						class={cn(
							'flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-sm transition-colors',
							i === wizard.stepIndex
								? 'bg-primary/10 font-medium text-foreground'
								: 'text-muted-foreground hover:bg-muted/40'
						)}
					>
						<span
							class={cn(
								'flex h-5 w-5 shrink-0 items-center justify-center rounded-full border text-xs',
								status === 'created' ||
									status === 'existing' ||
									status === 'done'
									? 'border-primary bg-primary text-primary-foreground'
									: i === wizard.stepIndex
										? 'border-primary text-primary'
										: 'border-muted-foreground/40'
							)}
						>
							{#if status === 'created' || status === 'existing' || status === 'done'}
								<Check class="h-3 w-3" />
							{:else if status === 'skipped'}
								<Minus class="h-3 w-3" />
							{:else}
								{i + 1}
							{/if}
						</span>
						<span class="min-w-0 flex-1 truncate">{s.title}</span>
						{#if i === wizard.stepIndex}
							<ChevronRight class="h-4 w-4 shrink-0 text-primary" />
						{/if}
					</button>
				{/each}
			</nav>

			<div class="border-t pt-4">
				<Button
					variant="ghost"
					size="sm"
					class="text-muted-foreground"
					onclick={() => wizard.reset()}
				>
					<RotateCcw class="mr-1 h-3.5 w-3.5" />
					Start over
				</Button>
			</div>
		</div>
	</aside>

	<main class="min-w-0 flex-1">
		<!-- Mobile step indicator -->
		<div class="mb-4 flex items-center justify-between md:hidden">
			<div>
				<div class="text-sm font-medium">{step?.title}</div>
				<div class="text-xs text-muted-foreground">
					Step {wizard.stepIndex + 1} of {wizard.steps.length}
				</div>
			</div>
			<Button variant="ghost" size="sm" onclick={() => wizard.reset()}>
				<RotateCcw class="h-3.5 w-3.5" />
			</Button>
		</div>

		{#if step}
			{#key step.id}
				{#if step.kind === 'entity'}
					<EntityStep {step} {wizard} onDone={() => wizard.next()} />
				{:else if step.kind === 'choice'}
					<ChoiceStep {step} {wizard} onDone={() => wizard.next()} />
				{:else if step.kind === 'info'}
					<InfoStep {step} {wizard} onDone={() => wizard.next()} />
				{:else}
					<ReviewStep {def} {wizard} />
				{/if}
			{/key}
		{/if}

		<div class="mx-auto flex max-w-4xl justify-between pb-8">
			<Button
				variant="outline"
				disabled={wizard.isFirst}
				onclick={() => wizard.back()}
			>
				Back
			</Button>
			{#if step?.optional}
				<Button
					variant="ghost"
					class="text-muted-foreground"
					onclick={() => {
						wizard.skip(step.id);
						wizard.next();
					}}
				>
					<SkipForward class="mr-1 h-4 w-4" />
					Skip this step
				</Button>
			{/if}
		</div>
	</main>
</div>
