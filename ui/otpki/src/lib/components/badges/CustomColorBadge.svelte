<script lang="ts">
	import type { Snippet } from 'svelte';

	import { Badge } from '#lib/components/shadcn/ui/badge';
	interface BadgeProps {
		class: string;
		children?: Snippet;
	}
	let { class: className, children }: BadgeProps = $props();
</script>

<Badge class={className}>
	{@render children?.()}
</Badge>
