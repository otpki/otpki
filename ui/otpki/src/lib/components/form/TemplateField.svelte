<script lang="ts">
	import { Braces, Check, Copy, Plus, TriangleAlert, X } from '@lucide/svelte';
	import { tick } from 'svelte';
	import { toast } from 'svelte-sonner';

	import { Button } from '#lib/components/shadcn/ui/button';
	import * as Popover from '#lib/components/shadcn/ui/popover';
	import { Switch } from '#lib/components/shadcn/ui/switch';
	import { cn } from '#lib/utils/shadcn';

	interface Alias {
		alias: string;
		category?: string;
	}

	type PartKind = 'delim' | 'field' | 'unknown' | 'string' | 'code';

	interface Part {
		text: string;
		kind: PartKind;
	}

	type Segment =
		| { kind: 'text'; text: string }
		| { kind: 'action'; parts: Part[]; broken: boolean };

	interface Props {
		value?: string | string[];
		onchange?: (value: string | string[]) => void;
		id?: string;
		placeholder?: string;
		disabled?: boolean;
		multiple?: boolean;
		class?: string;
		aliases?: (string | Record<string, string[] | undefined>)[];
	}

	let {
		value = $bindable(),
		onchange,
		id,
		placeholder = 'Enter template string',
		disabled = false,
		multiple = false,
		class: className,
		aliases = []
	}: Props = $props();

	const DEFAULT_TEXT = 'default';

	const aliasList = $derived<Alias[]>(
		aliases.flatMap((al) =>
			typeof al === 'string'
				? [{ alias: al }]
				: Object.entries(al).flatMap(
						([category, names]) =>
							names?.map((alias) => ({ alias, category })) ?? []
					)
		)
	);
	const known = $derived(new Set(aliasList.map((a) => a.alias)));
	const uncategorized = $derived(aliasList.filter((a) => !a.category));
	const categories = $derived.by(() => {
		const groups: Record<string, Alias[]> = {};
		for (const a of aliasList) {
			if (!a.category) continue;
			groups[a.category] = [...(groups[a.category] ?? []), a];
		}
		return Object.entries(groups);
	});

	const items = $derived<string[]>(
		multiple ? (Array.isArray(value) ? value : value ? [value] : []) : []
	);
	const single = $derived(multiple ? '' : ((value as string) ?? ''));

	// Split action body into strings, field refs, rest
	function actionParts(inner: string): Part[] {
		const out: Part[] = [];
		const re =
			/("(?:[^"\\]|\\.)*"|`[^`]*`)|(\$?\.[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)/g;
		let last = 0;
		let m: RegExpExecArray | null;
		while ((m = re.exec(inner)) !== null) {
			if (m.index > last)
				out.push({ text: inner.slice(last, m.index), kind: 'code' });
			if (m[1] !== undefined) {
				out.push({ text: m[0], kind: 'string' });
			} else {
				const prev = m.index > 0 ? inner[m.index - 1] : '';
				const chained = /[\w)]/.test(prev);
				const root = m[0].replace(/^\$?\./, '').split('.')[0];
				const valid = known.size === 0 || known.has(root);
				out.push({
					text: m[0],
					kind: chained ? 'code' : valid ? 'field' : 'unknown'
				});
			}
			last = re.lastIndex;
		}
		if (last < inner.length)
			out.push({ text: inner.slice(last), kind: 'code' });
		return out;
	}

	function tokenize(v: string): Segment[] {
		const out: Segment[] = [];
		let i = 0;
		while (i < v.length) {
			const open = v.indexOf('{{', i);
			if (open === -1) {
				out.push({ kind: 'text', text: v.slice(i) });
				break;
			}
			if (open > i) out.push({ kind: 'text', text: v.slice(i, open) });
			const close = v.indexOf('}}', open + 2);
			if (close === -1) {
				out.push({
					kind: 'action',
					broken: true,
					parts: [{ text: v.slice(open), kind: 'code' }]
				});
				break;
			}
			out.push({
				kind: 'action',
				broken: false,
				parts: [
					{ text: '{{', kind: 'delim' },
					...actionParts(v.slice(open + 2, close)),
					{ text: '}}', kind: 'delim' }
				]
			});
			i = close + 2;
		}
		return out;
	}

	const partClass: Record<PartKind, string> = {
		delim: 'text-muted-foreground',
		code: 'text-foreground',
		string: 'text-success',
		field: 'text-primary',
		unknown: 'text-destructive underline decoration-wavy underline-offset-2'
	};

	const issue = $derived.by(() => {
		const all = multiple ? items : [single];
		const unknown: string[] = [];
		let broken = false;
		for (const v of all) {
			for (const seg of tokenize(v)) {
				if (seg.kind !== 'action') continue;
				if (seg.broken) broken = true;
				for (const p of seg.parts) {
					if (p.kind === 'unknown' && !unknown.includes(p.text))
						unknown.push(p.text);
				}
			}
		}
		if (unknown.length > 0)
			return `Unknown variable${unknown.length > 1 ? 's' : ''}: ${unknown.join(', ')}`;
		if (broken) return 'Missing closing }}';
		return null;
	});

	let open = $state(false);
	let withDefault = $state(false);
	let defaultText = $state(DEFAULT_TEXT);
	let defaultInputEl = $state<HTMLInputElement>();
	let copiedAlias = $state<string | null>(null);
	let copiedTimer: ReturnType<typeof setTimeout> | undefined;

	let singleEl = $state<HTMLInputElement>();
	let singleBackdrop = $state<HTMLDivElement>();
	let rowEls = $state<Record<number, HTMLInputElement>>({});
	let rowBackdrops = $state<Record<number, HTMLDivElement>>({});
	let activeIndex = $state<number | null>(null);

	let pendingCaret: { index: number; start: number; end: number } | null = null;

	const switchId = $derived(`${id ?? 'template'}-default-toggle`);

	function fmt(alias: string) {
		return `{{.${alias}}}`;
	}

	function fmtDefault(alias: string) {
		return `{{or .${alias} ${JSON.stringify(defaultText)}}}`;
	}

	function rowText(alias: string) {
		return withDefault ? fmtDefault(alias) : fmt(alias);
	}

	function snippetFor(alias: string) {
		const text = rowText(alias);
		if (!withDefault || defaultText !== DEFAULT_TEXT)
			return { text, selStart: text.length, selEnd: text.length };
		const selStart = text.indexOf('"') + 1;
		return { text, selStart, selEnd: selStart + DEFAULT_TEXT.length };
	}

	async function handleDefaultToggle(checked: boolean) {
		if (!checked) return;
		await tick();
		defaultInputEl?.focus();
		defaultInputEl?.select();
	}

	function syncScroll(index = -1) {
		const input = index < 0 ? singleEl : rowEls[index];
		const backdrop = index < 0 ? singleBackdrop : rowBackdrops[index];
		if (input && backdrop) backdrop.scrollLeft = input.scrollLeft;
	}

	function emit() {
		onchange?.((value as string | string[]) ?? (multiple ? [] : ''));
	}

	function handleInput() {
		emit();
		syncScroll();
	}

	async function addItem() {
		const index = items.length;
		value = [...items, ''];
		emit();
		await tick();
		rowEls[index]?.focus();
	}

	function removeItem(index: number) {
		const next = items.filter((_, i) => i !== index);
		value = next.length > 0 ? next : undefined;
		emit();
		if (activeIndex === index) activeIndex = null;
		else if (activeIndex !== null && activeIndex > index) activeIndex -= 1;
	}

	function updateItem(index: number, val: string) {
		const next = [...items];
		next[index] = val;
		value = next;
		emit();
		syncScroll(index);
	}

	function applyCaret() {
		if (!pendingCaret) return;
		const { index, start, end } = pendingCaret;
		const el = index < 0 ? singleEl : rowEls[index];
		if (!el) return;
		el.focus();
		el.setSelectionRange(start, end);
		syncScroll(index);
	}

	async function insert(alias: string) {
		const { text, selStart, selEnd } = snippetFor(alias);
		let index = -1;
		let el: HTMLInputElement | undefined = singleEl;
		let current = single;
		if (multiple) {
			index =
				activeIndex !== null && activeIndex < items.length
					? activeIndex
					: Math.max(items.length - 1, 0);
			el = rowEls[index];
			current = items[index] ?? '';
		}
		const start = el?.selectionStart ?? current.length;
		const end = el?.selectionEnd ?? current.length;
		const next = current.slice(0, start) + text + current.slice(end);
		if (multiple) {
			const arr = [...items];
			arr[index] = next;
			value = arr;
		} else {
			value = next;
		}
		emit();
		pendingCaret = { index, start: start + selStart, end: start + selEnd };
		open = false;
		await tick();
		applyCaret();
	}

	// Refocus input instead of trigger on close
	function handleCloseAutoFocus(e: Event) {
		if (!pendingCaret) return;
		e.preventDefault();
		applyCaret();
		pendingCaret = null;
	}

	function handleOpenChange(next: boolean) {
		if (next) {
			pendingCaret = null;
			copiedAlias = null;
		}
	}

	async function copy(alias: string) {
		const text = rowText(alias);
		try {
			await navigator.clipboard.writeText(text);
			copiedAlias = alias;
			clearTimeout(copiedTimer);
			copiedTimer = setTimeout(() => (copiedAlias = null), 1500);
			toast.success('Copied', { description: text });
		} catch {
			toast.error('Failed to copy');
		}
	}

	const backdropClass =
		'pointer-events-none absolute inset-0 flex items-center overflow-hidden px-3 text-base whitespace-pre md:text-sm';
</script>

{#snippet tokens(v: string, bare: boolean)}
	{#each tokenize(v) as seg, i (i)}{#if seg.kind === 'text'}<span
				class="text-foreground">{seg.text}</span
			>{:else}<span
				class={cn(
					!bare && 'rounded-sm',
					!bare &&
						(seg.broken
							? 'bg-destructive/10 text-destructive'
							: 'bg-primary/10')
				)}
				>{#each seg.parts as p, j (j)}<span class={partClass[p.kind]}
						>{p.text}</span
					>{/each}</span
			>{/if}{/each}
{/snippet}

{#snippet row(a: Alias)}
	{@const text = rowText(a.alias)}
	{@const copied = copiedAlias === a.alias}
	<div class="flex items-center gap-0.5">
		<button
			type="button"
			title={`Insert ${text}`}
			class="flex h-8 min-w-0 flex-1 items-center rounded-md px-2 font-mono text-xs transition-colors outline-none hover:bg-accent focus-visible:bg-accent"
			onclick={() => insert(a.alias)}
		>
			<span class="truncate whitespace-pre">{@render tokens(text, true)}</span>
		</button>
		<button
			type="button"
			title={`Copy ${text}`}
			aria-label={`Copy ${text}`}
			class={cn(
				'flex size-7 shrink-0 items-center justify-center rounded-md transition-colors outline-none hover:bg-accent focus-visible:bg-accent',
				copied
					? 'text-success'
					: 'text-muted-foreground/50 hover:text-foreground'
			)}
			onclick={() => copy(a.alias)}
		>
			{#if copied}
				<Check class="size-3.5" />
			{:else}
				<Copy class="size-3.5" />
			{/if}
		</button>
	</div>
{/snippet}

{#snippet variables()}
	{#if aliasList.length > 0}
		<Popover.Root bind:open onOpenChange={handleOpenChange}>
			<Popover.Trigger
				{disabled}
				title="Insert template variable"
				aria-label="Insert template variable"
				class="flex h-9 shrink-0 items-center px-2.5 text-muted-foreground transition-colors outline-none hover:text-foreground focus-visible:text-foreground disabled:pointer-events-none disabled:opacity-50 data-[state=open]:text-foreground"
			>
				<Braces class="h-4 w-4" />
			</Popover.Trigger>
			<Popover.Content
				align="start"
				class="w-80 p-0"
				onCloseAutoFocus={handleCloseAutoFocus}
			>
				<div class="border-b px-3 py-2">
					<p class="text-sm font-medium">Template variables</p>
					<p class="text-xs text-muted-foreground">
						Click to insert at the cursor
					</p>
				</div>
				<div class="max-h-72 overflow-y-auto p-1.5">
					{#each uncategorized as a (a.alias)}
						{@render row(a)}
					{/each}
					{#each categories as [category, list], i (category)}
						<p
							class={cn(
								'px-2 pb-1 text-[0.65rem] font-medium tracking-wider text-muted-foreground/70 uppercase',
								i > 0 || uncategorized.length > 0 ? 'pt-3' : 'pt-1'
							)}
						>
							{category}
						</p>
						{#each list as a (a.alias)}
							{@render row(a)}
						{/each}
					{/each}
				</div>
				<div class="flex h-10 items-center gap-2 border-t bg-muted/30 px-3">
					<Switch
						id={switchId}
						bind:checked={withDefault}
						onCheckedChange={handleDefaultToggle}
					/>
					<label
						for={switchId}
						title="Use a fallback when the variable is empty"
						class="shrink-0 cursor-pointer text-xs text-muted-foreground select-none"
					>
						Default value
					</label>
					{#if withDefault}
						<input
							type="text"
							bind:value={defaultText}
							bind:this={defaultInputEl}
							placeholder={DEFAULT_TEXT}
							aria-label="Default value text"
							autocomplete="off"
							spellcheck="false"
							class="h-7 min-w-0 flex-1 rounded-md border border-input bg-background px-2 font-mono text-xs outline-none placeholder:text-muted-foreground/60 focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 dark:bg-input/30"
						/>
					{/if}
				</div>
			</Popover.Content>
		</Popover.Root>
	{/if}
{/snippet}

{#snippet issueLine()}
	{#if issue}
		<p class="mt-1.5 flex items-center gap-1.5 text-xs text-destructive">
			<TriangleAlert class="size-3.5 shrink-0" />
			<span class="truncate">{issue}</span>
		</p>
	{/if}
{/snippet}

{#if multiple}
	<div class={cn('rounded-md border border-input shadow-xs', className)}>
		<div class="flex items-center border-b border-border">
			{@render variables()}
			{#if !disabled}
				<div class="ml-auto pr-1">
					<Button
						type="button"
						variant="ghost"
						size="icon"
						class="h-7 w-7 text-muted-foreground hover:text-foreground"
						onclick={addItem}
						{disabled}
					>
						<Plus class="h-3.5 w-3.5" />
					</Button>
				</div>
			{/if}
		</div>
		{#if items.length > 0}
			<div class="divide-y divide-border">
				{#each items as item, index (index)}
					<div class="group flex items-center">
						<div class="relative min-w-0 flex-1">
							<div
								bind:this={rowBackdrops[index]}
								aria-hidden="true"
								class={backdropClass}
							>
								{@render tokens(item, false)}
							</div>
							<input
								id={index === 0 ? id : undefined}
								type="text"
								value={item}
								{disabled}
								{placeholder}
								autocomplete="off"
								spellcheck="false"
								oninput={(e) => updateItem(index, e.currentTarget.value)}
								onfocus={() => (activeIndex = index)}
								onscroll={() => syncScroll(index)}
								bind:this={rowEls[index]}
								class={cn(
									'flex h-9 w-full min-w-0 bg-transparent px-3 py-1 text-base outline-none selection:bg-primary selection:text-primary-foreground placeholder:text-muted-foreground disabled:cursor-not-allowed disabled:opacity-50 md:text-sm',
									'text-transparent caret-foreground'
								)}
							/>
						</div>
						{#if !disabled}
							<div
								class="flex items-center pr-2 opacity-0 transition-opacity group-focus-within:opacity-100 group-hover:opacity-100"
							>
								<Button
									type="button"
									variant="ghost"
									size="icon"
									class="h-6 w-6 text-muted-foreground hover:text-destructive"
									onclick={() => removeItem(index)}
								>
									<X class="h-3 w-3" />
								</Button>
							</div>
						{/if}
					</div>
				{/each}
			</div>
		{:else}
			<div
				class="flex h-9 items-center justify-center text-sm text-muted-foreground"
			>
				No items
			</div>
		{/if}
	</div>
	{@render issueLine()}
{:else}
	<div
		class={cn(
			'flex items-center rounded-md border border-input shadow-xs',
			className
		)}
	>
		{@render variables()}
		{#if aliasList.length > 0}
			<div class="w-px shrink-0 self-stretch bg-border"></div>
		{/if}
		<div class="relative min-w-0 flex-1">
			<div bind:this={singleBackdrop} aria-hidden="true" class={backdropClass}>
				{@render tokens(single, false)}
			</div>
			<input
				{id}
				type="text"
				bind:value
				bind:this={singleEl}
				{disabled}
				{placeholder}
				autocomplete="off"
				spellcheck="false"
				oninput={handleInput}
				onscroll={() => syncScroll()}
				class={cn(
					'flex h-9 w-full min-w-0 border-input bg-background px-3 py-1 text-base shadow-xs ring-offset-background transition-[color,box-shadow] outline-none selection:bg-primary selection:text-primary-foreground placeholder:text-muted-foreground disabled:cursor-not-allowed disabled:opacity-50 md:text-sm dark:bg-input/30',
					'focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50',
					'rounded-l-none rounded-r-md border-0 text-transparent caret-foreground shadow-none'
				)}
			/>
		</div>
	</div>
	{@render issueLine()}
{/if}
