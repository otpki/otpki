<script lang="ts">
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	setHeaderTitle('Page not found');
</script>

<div
	class="flex h-full flex-col items-center justify-center gap-2 p-8 text-center"
>
	<h2 class="text-xl font-semibold">Page not found</h2>
	<p class="text-sm text-muted-foreground">
		The requested page does not exist.
	</p>
</div>
