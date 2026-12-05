import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [svelte()],
  clearScreen: false,
  server: {
    host: "127.0.0.1",
    port: 1420,
    strictPort: true,
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    // Vite 8 minifies production builds with oxc. Source maps are not emitted,
    // so a release installer does not contain the original frontend source.
    minify: "oxc",
    sourcemap: false,
  },
});
