<script lang="ts">
  import { route } from "../lib/router.svelte";
  import { checkStatus } from "../lib/source";
  import type { CheckInfo, CheckStatus } from "../lib/types";
  import CheckResult from "./CheckResult.svelte";
  import CheckRunning from "./CheckRunning.svelte";
  import CheckStart from "./CheckStart.svelte";
  import Header from "./Header.svelte";
  import Loading from "./Loading.svelte";

  /** The single-file check: `#/check` uploads a file, `#/check/<id>` follows
   *  its engines live and then shows the result. */
  let { info }: { info: CheckInfo } = $props();

  const id = $derived(route.path.split("/")[2] || (route.path.startsWith("/check") ? "" : info.focus ?? ""));
  let status = $state<CheckStatus | null>(null);
  let error = $state<unknown>(null);
  let lost = $state(false);

  $effect(() => {
    const my = id;
    status = null;
    error = null;
    lost = false;
    if (!my) return;
    let stop = false;
    let failures = 0;
    let t: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      try {
        const s = await checkStatus(my);
        if (stop) return;
        failures = 0;
        lost = false;
        status = s;
        if (s.state === "done" || s.state === "failed") return;
      } catch (e) {
        if (stop) return;
        if (!status) { error = e; return; }
        // the process ended (Ctrl+C): say so after a few tries
        if (++failures >= 3) lost = true;
      }
      if (!stop) t = setTimeout(tick, 1000);
    };
    tick();
    return () => { stop = true; clearTimeout(t); };
  });

  const nav = $derived([
    ...(info.main ? [{ key: "/", label: "Result", href: "#/" }] : []),
    { key: "/check", label: "Check a file", href: "#/check" },
  ]);
</script>

<Header {nav} active="/check" mode="Local server · single file" />

<main class="mx-auto max-w-7xl px-4 py-6">
  {#if !id}
    <CheckStart {info} />
  {:else if error}
    <Loading {error} />
  {:else if !status}
    <Loading />
  {:else}
    {#if lost}
      <div class="mb-4 rounded-lg border border-zinc-300 p-4 text-sm dark:border-zinc-700" role="alert" data-testid="check-lost">
        <span aria-hidden="true" style:color="var(--warning)">⚠</span> Lost the connection: the <code class="font-mono">filia</code> process has ended or was stopped.
      </div>
    {/if}
    {#if status.state === "done"}
      {#key status.id}<CheckResult {status} />{/key}
    {:else}
      <CheckRunning {status} />
    {/if}
  {/if}
</main>
