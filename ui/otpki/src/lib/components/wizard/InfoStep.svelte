<script lang="ts">
	import { Button } from '#lib/components/shadcn/ui/button';
	import * as Card from '#lib/components/shadcn/ui/card';
	import type { WizardState } from '#lib/stores/wizard.svelte';
	import type { InfoWizardStep } from '#lib/types/wizard';

	interface Props {
		step: InfoWizardStep;
		wizard: WizardState;
		onDone: () => void;
	}

	let { step, wizard, onDone }: Props = $props();

	function confirm() {
		wizard.complete(step.id, { status: 'done' });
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
		{#each step.paragraphs as paragraph, i (i)}
			<p class="text-sm leading-relaxed text-muted-foreground">{paragraph}</p>
		{/each}
	</Card.Content>
	<Card.Footer class="flex justify-end px-4 py-4">
		<Button onclick={confirm}>Get started</Button>
	</Card.Footer>
</Card.Root>
