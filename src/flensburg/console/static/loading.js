// The page shown while the console reads its history back. It asks how far that is and opens the
// console when it is done. Each question gives up after a few seconds: during an update a request
// can be left hanging on a container that is gone, and a plain reload would wait on it for minutes.
(() => {
  "use strict";
  const state = document.getElementById("loading-state");
  const bar = document.getElementById("loading-bar");
  const ask = async () => {
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(), 4000);
    try {
      const r = await fetch("/healthz", { cache: "no-store", signal: stop.signal });
      const d = await r.json();
      if (r.ok && !d.loading) {
        state.textContent = "Done, opening the console.";
        location.reload();
        return;
      }
      if (typeof d.progress === "number") {
        bar.value = d.progress;
        state.textContent = `${d.progress}% read`;
      }
    } catch (err) {
      state.textContent = "The console is not answering yet, trying again.";
    } finally {
      clearTimeout(timer);
    }
    setTimeout(ask, 2000);
  };
  ask();
})();
