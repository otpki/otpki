import { getContext, setContext } from 'svelte';

// Whether the form's "advanced options" toggle is on. Provided by MutationForm
// so nested fields/groups at any depth can read it without prop drilling.
const CONTEXT_KEY = Symbol('form-advanced-visibility');

export function provideAdvancedVisibility(show: () => boolean): void {
	setContext(CONTEXT_KEY, show);
}

// Returns a getter; defaults to always-on outside MutationForm (or for forms
// with no advanced-marked fields) so callers can stay simple.
export function useAdvancedVisibility(): () => boolean {
	return getContext<() => boolean>(CONTEXT_KEY) ?? (() => true);
}
