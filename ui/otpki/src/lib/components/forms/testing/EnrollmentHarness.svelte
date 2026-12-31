<script lang="ts">
	import { QueryClient, QueryClientProvider } from '#lib/pki-query';
	import { setHeaderContext } from '#lib/stores/header.svelte';

	import EnrollmentForm from '../EnrollmentForm.svelte';

	setHeaderContext();
	const client = new QueryClient({
		defaultOptions: { queries: { retry: false } }
	});
</script>

<QueryClientProvider {client}>
	<EnrollmentForm />
</QueryClientProvider>
