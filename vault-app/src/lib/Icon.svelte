<script lang="ts">
  let { name }: { name: string } = $props();
</script>

<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
  {#if name === "list"}
    <path d="M9 6h11M9 12h11M9 18h11M4 6h.01M4 12h.01M4 18h.01" />
  {:else if name === "star"}
    <path d="m12 3.5 2.2 4.8 5.3.5-4 3.5 1.2 5.2L12 15.2 7.3 17.5 8.5 12.3l-4-3.5 5.3-.5L12 3.5z" />
  {:else if name === "key"}
    <circle cx="8" cy="15" r="3.5" />
    <path d="M11 15h9l-2 2M18 15l-1.5 1.5" />
  {:else if name === "note"}
    <path d="M7 3.5h7l4 4V20a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4.5a1 1 0 0 1 1-1z" />
    <path d="M14 3.5V8h4.5M8.5 12h7M8.5 16h5" />
  {:else if name === "file"}
    <path d="M7 3.5h7l4 4V20a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4.5a1 1 0 0 1 1-1z" />
    <path d="M14 3.5V8h4.5" />
  {:else if name === "settings"}
    <circle cx="12" cy="12" r="3" />
    <path d="M12 3.5v2.2M12 18.3V20.5M4.8 7.2l1.8 1.2M17.4 15.6l1.8 1.2M4.8 16.8l1.8-1.2M17.4 8.4l1.8-1.2" />
  {:else if name === "lock"}
    <rect x="6" y="10" width="12" height="9" rx="1.5" />
    <path d="M8.5 10V7.5a3.5 3.5 0 0 1 7 0V10" />
  {:else if name === "search"}
    <circle cx="11" cy="11" r="6" />
    <path d="m16 16 4 4" />
  {:else if name === "plus"}
    <path d="M12 5v14M5 12h14" />
  {:else if name === "folder"}
    <path d="M3.5 7.5A1.5 1.5 0 0 1 5 6h4l1.5 2H19a1.5 1.5 0 0 1 1.5 1.5v8A1.5 1.5 0 0 1 19 19H5a1.5 1.5 0 0 1-1.5-1.5v-10z" />
  {:else if name === "eye"}
    <path d="M2.5 12S6 6.5 12 6.5 21.5 12 21.5 12 18 17.5 12 17.5 2.5 12 2.5 12z" />
    <circle cx="12" cy="12" r="2.5" />
  {:else}
    <path d="M4 12h16M12 4v16" />
  {/if}
</svg>
