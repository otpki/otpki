<script lang="ts">
	import { cn } from '#lib/utils/shadcn';

	interface Props {
		value: boolean;
	}

	let { value }: Props = $props();
</script>

<div
	class={cn(
		'-m-4 flex h-14 min-w-16 items-center justify-center px-4 text-sm',
		value ? 'bg-muted text-foreground' : 'text-muted-foreground'
	)}
>
	{value ? 'True' : 'False'}
</div>
