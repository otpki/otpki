import type {
	WizardContext,
	WizardDefinition,
	WizardStepResult
} from '#lib/types/wizard';
import { browser } from '$app/env';

interface PersistedWizard {
	v: 1;
	stepIndex: number;
	results: Record<string, WizardStepResult>;
	drafts: Record<string, Record<string, unknown>>;
}

// Progress state for one wizard run. Persisted to localStorage under
// `otpki.wizard.<def.id>` so a run is resumable across sessions and replayable
// (steps stay navigable after completion; reset() starts over).
export class WizardState {
	#def: WizardDefinition;
	#storageKey: string;

	stepIndex = $state(0);
	results = $state<Record<string, WizardStepResult>>({});
	drafts = $state<Record<string, Record<string, unknown>>>({});

	constructor(def: WizardDefinition) {
		this.#def = def;
		this.#storageKey = `otpki.wizard.${def.id}`;
		this.#hydrate();
	}

	get context(): WizardContext {
		return this.results;
	}

	// Steps whose `requires` gate passes given the results recorded so far
	get steps() {
		return this.#def.steps.filter(
			(step) => step.requires?.(this.context) ?? true
		);
	}

	get currentStep() {
		return this.steps[Math.min(this.stepIndex, this.steps.length - 1)];
	}

	get isFirst(): boolean {
		return this.stepIndex <= 0;
	}

	get isLast(): boolean {
		return this.stepIndex >= this.steps.length - 1;
	}

	get completedCount(): number {
		return this.steps.filter(
			(step) =>
				this.results[step.id] && this.results[step.id].status !== 'pending'
		).length;
	}

	resultFor(stepId: string): WizardStepResult | undefined {
		return this.results[stepId];
	}

	draftFor(stepId: string): Record<string, unknown> | undefined {
		return this.drafts[stepId];
	}

	goTo(index: number): void {
		this.stepIndex = Math.max(0, Math.min(index, this.steps.length - 1));
		this.#persist();
	}

	next(): void {
		this.goTo(this.stepIndex + 1);
	}

	back(): void {
		this.goTo(this.stepIndex - 1);
	}

	complete(stepId: string, result: WizardStepResult): void {
		this.results[stepId] = result;
		this.#persist();
	}

	skip(stepId: string): void {
		this.complete(stepId, { status: 'skipped' });
	}

	saveDraft(stepId: string, data: Record<string, unknown>): void {
		this.drafts[stepId] = data;
		this.#persist();
	}

	clearDraft(stepId: string): void {
		delete this.drafts[stepId];
		this.#persist();
	}

	reset(): void {
		this.results = {};
		this.drafts = {};
		this.stepIndex = 0;
		if (browser) {
			try {
				localStorage.removeItem(this.#storageKey);
			} catch {
				/* noop */
			}
		}
	}

	#hydrate(): void {
		if (!browser) return;
		try {
			const raw = localStorage.getItem(this.#storageKey);
			if (!raw) return;
			const persisted = JSON.parse(raw) as PersistedWizard;
			if (persisted.v !== 1) return;
			this.results = persisted.results ?? {};
			this.drafts = persisted.drafts ?? {};
			this.stepIndex = Math.max(
				0,
				Math.min(persisted.stepIndex ?? 0, this.steps.length - 1)
			);
		} catch {
			/* corrupt state — start fresh */
		}
	}

	#persist(): void {
		if (!browser) return;
		try {
			const persisted: PersistedWizard = {
				v: 1,
				stepIndex: this.stepIndex,
				results: this.results,
				drafts: this.drafts
			};
			localStorage.setItem(this.#storageKey, JSON.stringify(persisted));
		} catch {
			/* storage full/blocked — progress stays in-memory */
		}
	}
}
