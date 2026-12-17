<script lang="ts">
  export interface NavItem { key: string; label: string; href: string }
  let { nav, active, mode, crumb = null, crumbHref = null }: {
    nav: NavItem[];
    active: string;
    mode: string;
    crumb?: string | null;
    crumbHref?: string | null;
  } = $props();

  // dark unless "light" was chosen
  let theme = $state(document.documentElement.dataset.theme === "light" ? "light" : "dark");
  function toggleTheme() {
    theme = theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("filia-theme", theme); } catch { /* file:// may deny storage */ }
  }
</script>

<header class="sticky top-0 z-10 border-b border-zinc-200 bg-white/85 backdrop-blur dark:border-zinc-800 dark:bg-zinc-950/85">
  <div class="mx-auto flex max-w-7xl items-center gap-4 px-4 py-3">
    <a href={crumbHref ?? "#/"} class="flex items-center gap-2 text-lg font-bold tracking-wide">
      <svg width="24" height="24" viewBox="0 0 28 28" aria-hidden="true"><rect x="1" y="1" width="12" height="26" rx="2" fill="none" stroke="var(--n-accent)" stroke-width="2"></rect><rect x="15" y="1" width="12" height="26" rx="2" fill="none" stroke="var(--n-accent)" stroke-width="2" opacity="0.5"></rect><path d="M5 9h4M5 14h4M19 9h4M19 14h4" stroke="var(--n-accent)" stroke-width="2"></path></svg>
      FILia</a>
    {#if crumb}
      <span class="text-zinc-400" aria-hidden="true">/</span>
      <span class="max-w-48 truncate font-medium" data-testid="crumb">{crumb}</span>
    {/if}
    <nav class="flex flex-wrap gap-1" aria-label="Main">
      {#each nav as n (n.key)}
        <a
          href={n.href}
          aria-current={active === n.key ? "page" : undefined}
          class="rounded-md px-3 py-1.5 text-sm {active === n.key
            ? 'glow bg-zinc-100 font-medium text-zinc-900 dark:bg-zinc-900 dark:text-zinc-50'
            : 'text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-50'}">{n.label}</a>
      {/each}
    </nav>
    <div class="ml-auto flex items-center gap-3">
      <span class="hidden rounded-full border border-zinc-200 px-2 py-0.5 text-xs text-zinc-500 sm:inline dark:border-zinc-700" data-testid="mode">{mode}</span>
      <button class="rounded-md p-1.5 text-zinc-600 hover:bg-zinc-100 dark:text-zinc-300 dark:hover:bg-zinc-800" onclick={toggleTheme} aria-label="Toggle dark mode" title="Toggle dark mode">
        <svg class="size-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" /></svg>
      </button>
    </div>
  </div>
</header>
