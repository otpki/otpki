import type { EntityKey } from '#lib/entities';

import type { FormOptions } from './components/form.svelte';

export type WizardStepStatus =
	'pending' | 'created' | 'existing' | 'skipped' | 'done';

export interface WizardStepResult {
	status: WizardStepStatus;
	entityId?: string;
	label?: string;
	choiceId?: string;
}

// Results of completed steps, addressed by step id. This is the context later
// steps read to prefill fields and gate optional branches — e.g. an issuing
// CA step defaults its parent to the root CA created earlier.
export type WizardContext = Readonly<Record<string, WizardStepResult>>;

interface WizardStepBase {
	id: string;
	title: string;
	description?: string;
	optional?: boolean;
	// Hide the step entirely when this returns false (e.g. a branch not taken)
	requires?: (ctx: WizardContext) => boolean;
}

// Create-or-select a PKI resource. Renders the entity descriptor's create
// form (same schemas/RPCs/field options as the standalone pages) or a picker
// over existing resources.
export interface EntityWizardStep extends WizardStepBase {
	kind: 'entity';
	entity: EntityKey;
	allowExisting?: boolean;
	initialValues?: (ctx: WizardContext) => Record<string, unknown>;
	options?: (ctx: WizardContext) => FormOptions | undefined;
	submitLabel?: string;
}

// A branching question whose answer can gate later steps via `requires`.
export interface ChoiceWizardStep extends WizardStepBase {
	kind: 'choice';
	options: { id: string; label: string; description?: string }[];
	defaultOption?: string;
}

export interface InfoWizardStep extends WizardStepBase {
	kind: 'info';
	paragraphs: string[];
}

export interface ReviewWizardStep extends WizardStepBase {
	kind: 'review';
}

export type WizardStep =
	EntityWizardStep | ChoiceWizardStep | InfoWizardStep | ReviewWizardStep;

export interface WizardDefinition {
	id: string;
	title: string;
	description?: string;
	steps: WizardStep[];
}
