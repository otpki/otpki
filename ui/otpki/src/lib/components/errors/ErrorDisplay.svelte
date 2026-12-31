<script lang="ts">
	import { Code, ConnectError } from '@connectrpc/connect';
	interface Props {
		message?: string;
		error: ConnectError;
	}

	let { message, error }: Props = $props();
</script>

<div class="py-8 text-center text-muted-foreground">
	<p>{message ?? ''}</p>
	{#if error.code == Code.PermissionDenied}
		<p class="mt-2 text-warning">Insufficient Permissions</p>
	{:else if error.code == Code.Unauthenticated}
		<p class="mt-2 text-warning">Authentication Required</p>
	{:else if error.code == Code.DeadlineExceeded}
		<p class="mt-2 text-warning">Request timedout</p>
	{:else if error.code == Code.NotFound}
		<p class="mt-2 text-sm">Not Found</p>
	{:else if error.code == Code.Internal}
		<p class="mt-2 text-destructive">Server Error</p>
	{:else}
		<p class="mt-2 text-destructive">{error.message}</p>
	{/if}
</div>
