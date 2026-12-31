// See https://svelte.dev/docs/kit/types#app.d.ts
// for information about these interfaces
declare global {
	namespace App {
		// interface Error {}
		// interface Locals {}
		// interface PageData {}
		// interface PageState {}
		// interface Platform {}
	}

	// App version
	declare const __VERSION__: string;
	// Hash of last commit
	declare const __GITHASH__: string;
	// Year of build
	declare const __PUBYEAR__: string;
	// Backend server host:port
	declare const __BACKEND__: string;
}

export {};
