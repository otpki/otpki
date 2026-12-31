<script lang="ts">
	import type { BadgeVariant } from '#lib/components/shadcn/ui/badge';
	import { Badge } from '#lib/components/shadcn/ui/badge';

	let { status }: { status: 'active' | 'revoked' | 'expired' | 'pending' } =
		$props();

	const statusConfig: Record<
		string,
		{ variant?: BadgeVariant; class?: string }
	> = {
		active: { class: 'bg-green-500 hover:bg-green-600' },
		revoked: { variant: 'destructive', class: '' },
		expired: { variant: 'secondary', class: '' },
		pending: { variant: 'outline', class: '' }
	};

	const config = statusConfig[status];
</script>

{#if config.variant != null}
	<Badge variant={config.variant} class={config.class}>
		{status}
	</Badge>
{/if}
