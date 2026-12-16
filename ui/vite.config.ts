import { defineConfig } from "vite";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import tailwindcss from "@tailwindcss/vite";
import { viteSingleFile } from "vite-plugin-singlefile";

// One self-contained index.html (JS + CSS inlined): the Rust binary embeds it,
// serves it, and injects the data into it for the offline HTML export.
export default defineConfig({
  plugins: [svelte(), tailwindcss(), viteSingleFile({ removeViteModuleLoader: true })],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    target: "es2022",
    assetsInlineLimit: Number.MAX_SAFE_INTEGER,
    modulePreload: false,
  },
  server: {
    // `npm run dev` against a running `filia serve REPORT --port 7777 --no-open`:
    // open its login URL once (the cookie is per host, not per port), then this server.
    host: "127.0.0.1",
    proxy: { "/api": { target: "http://127.0.0.1:7777", changeOrigin: true } },
  },
});
