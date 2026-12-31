<script lang="ts">
	import { cn } from '#lib/utils/shadcn';

	let {
		date,
		daysLeft,
		status
	}: {
		date: Date;
		daysLeft: number;
		status: string;
	} = $props();

	const formatDate = (date: Date) => {
		return new Intl.DateTimeFormat('en-US', {
			year: 'numeric',
			month: 'short',
			day: 'numeric'
		}).format(date);
	};

	const getExpiryClass = () => {
		if (status === 'expired' || status === 'revoked')
			return 'text-muted-foreground';
		if (daysLeft < 0) return 'text-red-600 font-medium';
		if (daysLeft <= 30) return 'text-orange-600 font-medium';
		if (daysLeft <= 90) return 'text-yellow-600';
		return 'text-green-600';
	};

	const getExpiryText = () => {
		if (status === 'expired') return 'Expired';
		if (status === 'revoked') return 'Revoked';
		if (daysLeft < 0) return 'Expired';
		if (daysLeft === 0) return 'Expires today';
		if (daysLeft === 1) return '1 day left';
		if (daysLeft <= 30) return `${daysLeft} days left`;
		return formatDate(date);
	};
</script>

<div class="flex flex-col">
	<span class={cn('text-sm', getExpiryClass())}>
		{getExpiryText()}
	</span>
	{#if status !== 'expired' && status !== 'revoked' && daysLeft <= 90 && daysLeft >= 0}
		<span class="text-xs text-muted-foreground">
			{formatDate(date)}
		</span>
	{/if}
</div>
