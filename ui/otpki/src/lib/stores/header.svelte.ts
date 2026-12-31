import { getContext, setContext } from 'svelte';

const HEADER_KEY = Symbol.for('otpki.header');

export class HeaderState {
	title = $state<string>('');

	setTitle(newTitle: string) {
		if (this.title != newTitle) {
			this.title = newTitle;
		}
	}
}

export function setHeaderContext() {
	return setContext(HEADER_KEY, new HeaderState());
}

export function getHeaderContext() {
	return getContext<HeaderState>(HEADER_KEY);
}

export function setHeaderTitle(title: string) {
	return getHeaderContext().setTitle(title);
}
