<script lang="ts">
	import { timestampDate } from '@bufbuild/protobuf/wkt';
	import { TrendingUp } from '@lucide/svelte';
	import { scaleUtc } from 'd3-scale';
	import { scaleBand } from 'd3-scale';
	import { curveLinearClosed, curveMonotoneX } from 'd3-shape';
	import { AreaChart, BarChart, LineChart, PieChart, Text } from 'layerchart';
	import { cubicInOut } from 'svelte/easing';

	import {
		Card,
		CardContent,
		CardDescription,
		CardHeader,
		CardTitle
	} from '#lib/components/shadcn/ui/card';
	import * as Chart from '#lib/components/shadcn/ui/chart';
	import { Skeleton } from '#lib/components/shadcn/ui/skeleton';
	import { createQuery } from '#lib/pki-query';
	import { cn } from '#lib/utils';
	import { getDashboardMetrics } from '#proto/otpki/public/issuance/metrics/v1/metrics-MetricsService_connectquery';

	import ErrorDisplay from '../errors/ErrorDisplay.svelte';

	let { class: className }: { class?: string } = $props();

	// Simple hash function to get a deterministic chart color index (1-5) from a string
	function getChartColorIndex(str: string): number {
		let hash = 0;
		for (let i = 0; i < str.length; i++) {
			hash = (hash * 31 + str.charCodeAt(i)) | 0;
		}
		return (Math.abs(hash) % 5) + 1;
	}

	// Chart configuration
	const chartConfig = {
		active: { label: 'Active', color: 'var(--chart-1)' },
		expired: { label: 'Expired', color: 'var(--chart-2)' },
		revoked: { label: 'Revoked', color: 'var(--chart-3)' },
		expiringSoon: { label: 'Expiring Soon', color: 'var(--chart-4)' },
		count: { label: 'Certificates', color: 'var(--chart-1)' },
		certificates: { label: 'Certificates', color: 'var(--chart-1)' },
		protocols: { label: 'Certificates', color: 'var(--chart-1)' }
	} satisfies Chart.ChartConfig;

	// Ring thickness of the status donut; also determines the center hole size
	const donutThickness = 28;

	// Every nonzero slice gets at least this share of the donut so small counts
	// (e.g. 2 revoked of 999) stay visible and hoverable
	const minSliceShare = 0.02;

	// Query for dashboard metrics data
	const metricsQuery = $derived(createQuery(getDashboardMetrics, {}));

	// Prepare data for charts
	const metrics = $derived(metricsQuery.data?.metrics);

	// Chart 1: Certificate Status Distribution
	const certificateStatusData = $derived.by(() => {
		if (!metrics?.certificateStatus) return [];
		const entries = Object.entries(metrics.certificateStatus)
			.map(([status, count]) => ({
				status,
				count: Number(count || 0),
				color: `color-mix(in srgb, var(--color-${status}) 75%, transparent)`
			}))
			.filter((s) => s.count > 0)
			.sort((a, b) => a.status.localeCompare(b.status));
		const total = entries.reduce((sum, s) => sum + s.count, 0);
		return entries.map((s) => ({
			...s,
			sliceValue: Math.max(s.count, total * minSliceShare)
		}));
	});

	// Cert donut breakdown
	const statusOrder = ['active', 'expiringSoon', 'expired', 'revoked'];
	const certificateStatusStats = $derived.by(() => {
		const status = (metrics?.certificateStatus ?? {}) as unknown as Record<
			string,
			bigint | number | undefined
		>;
		const extras = Object.keys(status).filter(
			(key) => !statusOrder.includes(key) && Number(status[key] || 0) > 0
		);
		return [...statusOrder, ...extras].map((key) => ({
			key,
			label:
				(chartConfig as Record<string, { label?: string }>)[key]?.label ?? key,
			count: Number(status[key] || 0),
			color: `color-mix(in srgb, ${
				(chartConfig as Record<string, { color?: string }>)[key]?.color ??
				'var(--muted-foreground)'
			} 75%, transparent)`
		}));
	});

	// Chart 2: Certificate Issuance Trend for area chart
	const issuanceTrendData = $derived(
		(
			metrics?.issuanceTrend?.map((point) => ({
				date: point.timestamp ? timestampDate(point.timestamp) : new Date(),
				count: Number(point.count || 0)
			})) || []
		).sort((a, b) => a.date.getTime() - b.date.getTime())
	);

	// Chart 3: Protocol Distribution
	const protocolDistributionData = $derived(
		(
			metrics?.protocolUsage?.map((item) => {
				const name =
					item.protocolName?.replace('ISSUING_PROTOCOL_', '') || 'Unknown';
				return {
					name,
					value: Number(item.certificateCount || 0)
				};
			}) || []
		).sort((a, b) => a.name.localeCompare(b.name))
	);

	// Chart 4: Top CAs
	const topCAsData = $derived(
		metrics?.caHierarchy?.nodes // Filter out ca's w/ no issued certs
			?.filter((node) => Number(node.certificatesIssued || 0) > 0)
			.sort(
				(a, b) =>
					Number(b.certificatesIssued || 0) - Number(a.certificatesIssued || 0)
			)
			.slice(0, 5)
			.map((node) => ({
				ca: node.name || 'Unknown',
				certificates: Number(node.certificatesIssued || 0),
				color: `color-mix(in srgb, var(--chart-${getChartColorIndex(node.name)}) 50%, transparent)`
			})) || []
	);

	// Calculate totals for summary cards
	const totalCertificates = $derived(
		certificateStatusData.reduce((sum, item) => sum + item.count, 0)
	);

	const totalProtocolCertificates = $derived(
		protocolDistributionData.reduce(
			(sum: number, item: { value: number }) => sum + item.value,
			0
		)
	);

	const totalIssuedLast30Days = $derived(
		issuanceTrendData.reduce(
			(sum: number, item: { count: number }) => sum + item.count,
			0
		)
	);

	const dateFormat = (v: Date) =>
		v.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
</script>

<div
	class={cn(
		'grid min-h-0 auto-rows-[minmax(16rem,1fr)] gap-4 sm:grid-cols-2',
		className
	)}
>
	{#if metricsQuery.isPending}
		{#each Array(4) as _, i (i)}
			<Skeleton class="h-full min-h-64" />
		{/each}
	{:else if metricsQuery.error}
		<Card class="sm:col-span-2">
			<CardContent class="pt-6">
				<ErrorDisplay
					error={metricsQuery.error}
					message="Error loading metrics"
				/>
			</CardContent>
		</Card>
	{:else if metrics}
		<!-- Summary Cards -->
		<Card class="flex h-full min-h-0 flex-col gap-4 overflow-hidden py-4">
			<CardHeader class="shrink-0 pb-0">
				<CardTitle class="text-base">Certificate Status</CardTitle>
				<CardDescription class="text-xs">
					Current distribution of all certificates
				</CardDescription>
			</CardHeader>
			<CardContent class="@container flex min-h-0 flex-1 items-center gap-4">
				{#if certificateStatusData.length > 0}
					<Chart.Container
						config={chartConfig}
						class="aspect-auto h-full w-full min-w-0 flex-1"
					>
						<PieChart
							data={certificateStatusData}
							key="status"
							value="sliceValue"
							series={[{ key: 'default', value: 'count' }]}
							c="color"
							innerRadius={-donutThickness}
							cornerRadius={3}
							padAngle={0.02}
						>
							{#snippet tooltip()}
								<Chart.Tooltip hideLabel nameKey="status" />
							{/snippet}
							{#snippet aboveMarks({ context })}
								{@const holeRadius =
									Math.min(context.width, context.height) / 2 - donutThickness}
								{@const total = totalCertificates.toLocaleString()}
								{@const valueSize = Math.max(
									14,
									Math.min(
										holeRadius * 0.55,
										(holeRadius * 1.8) / total.length,
										30
									)
								)}
								{@const labelSize = 12}
								<Text
									value={total}
									textAnchor="middle"
									verticalAnchor="middle"
									class="fill-foreground font-semibold"
									fontSize={valueSize}
									dy={-labelSize * 0.75}
								/>
								<Text
									value="Total"
									textAnchor="middle"
									verticalAnchor="middle"
									class="fill-muted-foreground!"
									fontSize={labelSize}
									dy={valueSize * 0.62}
								/>
							{/snippet}
						</PieChart>
					</Chart.Container>
				{:else}
					<div
						class="flex h-full min-w-0 flex-1 items-center justify-center text-muted-foreground"
					>
						<p class="text-sm">No certificates</p>
					</div>
				{/if}

				<div class="hidden w-44 shrink-0 flex-col gap-2 text-sm @sm:flex">
					{#each certificateStatusStats as stat (stat.key)}
						<div class="flex items-center gap-2">
							<span
								class="size-2.5 shrink-0 rounded-[2px]"
								style="background-color: {stat.color}"
							></span>
							<span class="min-w-0 truncate text-muted-foreground">
								{stat.label}
							</span>
							<span class="ml-auto font-medium tabular-nums">
								{stat.count.toLocaleString()}
							</span>
						</div>
					{/each}
					<div class="my-1 border-t"></div>
					<div class="flex items-center gap-2">
						<TrendingUp class="size-3.5 shrink-0 text-muted-foreground" />
						<span class="min-w-0 truncate text-muted-foreground">
							Issued (30d)
						</span>
						<span class="ml-auto font-medium tabular-nums">
							{totalIssuedLast30Days.toLocaleString()}
						</span>
					</div>
				</div>
			</CardContent>
		</Card>

		<!-- Chart 2: Certificate Issuance Trend (Area Chart) -->
		<Card class="flex h-full min-h-0 flex-col gap-4 overflow-hidden py-4">
			<CardHeader class="shrink-0 pb-0">
				<CardTitle class="text-base">Issuance Trend</CardTitle>
				<CardDescription class="text-xs">
					Certificates issued per day, last 30 days
				</CardDescription>
			</CardHeader>
			<CardContent class="min-h-0 flex-1 pb-0">
				{#if issuanceTrendData.length > 0}
					<Chart.Container
						config={chartConfig}
						class="mx-auto aspect-auto h-full w-full"
					>
						<AreaChart
							data={issuanceTrendData}
							x="date"
							xScale={scaleUtc()}
							axis={true}
							series={[
								{
									key: 'count',
									label: 'Certificates issued',
									color: chartConfig.count.color
								}
							]}
							props={{
								area: {
									curve: curveMonotoneX,
									'fill-opacity': 0.2,
									line: { class: 'stroke-2' },
									motion: 'tween'
								},
								xAxis: { format: dateFormat },
								yAxis: {
									format: (v: number) =>
										Number.isInteger(v) ? v.toLocaleString() : ''
								},
								highlight: { points: { r: 4 } }
							}}
						>
							{#snippet tooltip()}
								<Chart.Tooltip
									indicator="line"
									labelFormatter={(v: Date) => dateFormat(v)}
								/>
							{/snippet}
						</AreaChart>
					</Chart.Container>
				{:else}
					<div
						class="flex h-full items-center justify-center text-muted-foreground"
					>
						<p class="text-sm">No certificates issued in the last 30 days</p>
					</div>
				{/if}
			</CardContent>
		</Card>

		<!-- Chart 3: Protocol Distribution (Radar Chart) -->
		<Card class="flex h-full min-h-0 flex-col gap-4 overflow-hidden py-4">
			<CardHeader class="shrink-0 pb-0">
				<CardTitle class="text-base">Protocol Distribution</CardTitle>
				<CardDescription class="text-xs">
					{protocolDistributionData.length} active protocols, by certificate count
				</CardDescription>
			</CardHeader>
			<CardContent class="@container flex min-h-0 flex-1 items-center gap-4">
				{#if protocolDistributionData.length > 0}
					<Chart.Container
						config={chartConfig}
						class="aspect-auto h-full w-full min-w-0 flex-1 overflow-hidden"
					>
						<LineChart
							data={protocolDistributionData}
							series={[
								{
									key: 'value',
									label: 'Certificates',
									color: chartConfig.protocols.color
								}
							]}
							radial
							x="name"
							xScale={scaleBand()}
							points={{ r: 4 }}
							padding={24}
							props={{
								spline: {
									curve: curveLinearClosed,
									fill: 'var(--color-protocols)',
									fillOpacity: 0.6,
									stroke: 'var(--color-protocols)',
									strokeWidth: 2,
									motion: 'tween'
								},
								xAxis: {
									tickLength: 8
								},
								yAxis: {
									format: () => ''
								},
								grid: {
									radialY: 'linear'
								},
								tooltip: {
									context: {
										mode: 'voronoi',
										radius: 30
									}
								},
								highlight: {
									lines: false,
									points: false
								}
							}}
						>
							{#snippet tooltip()}
								<Chart.Tooltip />
							{/snippet}
						</LineChart>
					</Chart.Container>

					<div
						class="hidden max-h-full w-40 shrink-0 flex-col gap-1.5 self-start overflow-y-auto text-xs @sm:flex"
					>
						{#each protocolDistributionData as protocol (protocol.name)}
							<div class="flex items-center gap-2">
								<span class="min-w-0 truncate text-muted-foreground">
									{protocol.name}
								</span>
								<span class="ml-auto font-medium tabular-nums">
									{protocol.value.toLocaleString()}
								</span>
							</div>
						{/each}
						<div class="my-1 border-t"></div>
						<div class="flex items-center gap-2">
							<span class="min-w-0 truncate text-muted-foreground">Total</span>
							<span class="ml-auto font-medium tabular-nums">
								{totalProtocolCertificates.toLocaleString()}
							</span>
						</div>
					</div>
				{:else}
					<div
						class="flex h-full min-w-0 flex-1 items-center justify-center text-muted-foreground"
					>
						<p class="text-sm">No protocol activity</p>
					</div>
				{/if}
			</CardContent>
		</Card>

		<!-- Chart 4: Top CAs by Certificates (Bar Chart) -->
		<Card class="flex h-full min-h-0 flex-col gap-4 overflow-hidden py-4">
			<CardHeader class="shrink-0 pb-0">
				<CardTitle class="text-base">Top Certificate Authorities</CardTitle>
				<CardDescription class="text-xs">
					By certificates issued</CardDescription
				>
			</CardHeader>
			<CardContent class="min-h-0 flex-1 pb-0">
				{#if topCAsData.length > 0}
					<Chart.Container
						config={chartConfig}
						class="mx-auto aspect-auto h-full w-full overflow-hidden"
					>
						<BarChart
							data={topCAsData}
							orientation="horizontal"
							x="certificates"
							y="ca"
							axis="y"
							c="color"
							yScale={scaleBand().padding(0.25)}
							cRange={topCAsData.map((d: { color: string }) => d.color)}
							padding={{ right: 16 }}
							props={{
								bars: {
									stroke: 'none',
									radius: 5,
									rounded: 'all',
									initialWidth: 0,
									initialX: 0,
									motion: {
										x: {
											type: 'tween',
											duration: 500,
											easing: cubicInOut
										},
										width: {
											type: 'tween',
											duration: 500,
											easing: cubicInOut
										}
									}
								},
								highlight: { area: { fill: 'none' } },
								xAxis: { format: () => '' },
								yAxis: {
									tickLabelProps: {
										textAnchor: 'start',
										dx: 5,
										class: 'stroke-none fill-foreground!'
									}
								}
							}}
						/>
					</Chart.Container>
				{:else}
					<div
						class="flex h-full items-center justify-center text-muted-foreground"
					>
						<p class="text-sm">No CAs available</p>
					</div>
				{/if}
			</CardContent>
		</Card>
	{/if}
</div>
