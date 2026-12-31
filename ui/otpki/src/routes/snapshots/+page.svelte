<script lang="ts">
	import SnapshotManager from '#lib/components/snapshot/SnapshotManager.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';

	setHeaderTitle('Snapshots');
</script>

<div class="mx-auto w-full max-w-3xl space-y-6 p-6">
	<header class="space-y-1">
		<h1 class="text-2xl font-semibold tracking-tight">Snapshots</h1>
		<p class="text-sm text-muted-foreground">
			Back up and restore application data
		</p>
	</header>

	<SnapshotManager />
</div>
