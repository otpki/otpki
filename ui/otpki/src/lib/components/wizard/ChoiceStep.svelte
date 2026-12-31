<script lang="ts">
	import { Button } from '#lib/components/shadcn/ui/button';
	import * as Card from '#lib/components/shadcn/ui/card';
	import type { WizardState } from '#lib/stores/wizard.svelte';
	import type { ChoiceWizardStep } from '#lib/types/wizard';
	import { cn } from '#lib/utils/shadcn';

	interface Props {
		step: ChoiceWizardStep;
		wizard: WizardState;
		onDone: () => void;
	}

	let { step, wizard, onDone }: Props = $props();

	let selected = $state(
		wizard.resultFor(step.id)?.choiceId ?? step.defaultOption ?? ''
	);

	function confirm() {
		wizard.complete(step.id, { status: 'done', choiceId: selected });
		onDone();
	}
</script>

<Card.Root class="mx-auto my-8 max-w-4xl py-0 shadow-lg">
	<div
		class="border-b bg-linear-to-br from-primary/5 via-background to-muted/10 px-4 py-4"
	>
		<h2 class="text-xl font-bold tracking-tight text-foreground">
			{step.title}
		</h2>
		{#if step.description}
			<p class="mt-2 max-w-2xl text-sm text-muted-foreground">
				{step.description}
			</p>
		{/if}
	</div>
	<Card.Content class="space-y-3 p-6">
		{#each step.options as option (option.id)}
			<button
				type="button"
				onclick={() => (selected = option.id)}
				class={cn(
					'w-full rounded-lg border px-4 py-3 text-left transition-colors',
					selected === option.id
						? 'border-primary bg-primary/5 ring-1 ring-primary'
						: 'hover:bg-muted/40'
				)}
			>
				<div class="text-sm font-medium">{option.label}</div>
				{#if option.description}
					<div class="mt-1 text-xs text-muted-foreground">
						{option.description}
					</div>
				{/if}
			</button>
		{/each}
	</Card.Content>
	<Card.Footer class="flex justify-end px-4 py-4">
		<Button disabled={!selected} onclick={confirm}>Continue</Button>
	</Card.Footer>
</Card.Root>
