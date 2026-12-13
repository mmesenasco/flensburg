/* Flensburg - Console. Plain JavaScript, no build step. */
(function () {
  "use strict";

  const KINDS = ["syn", "connect", "payload", "decoy", "tarpit_enter", "tarpit_exit", "udp", "summary"];
  const PROTOS = ["tcp", "udp", "mixed"];
  const MAX_EVENTS = 60000;       // kept in the browser
  const LIST_ROWS = 250;          // rows in the live list
  const ROW_S = 2;                // seconds per waterfall row
  const ROW_PX = 2;
  const COLORS = { listed: "#e5484d", unlisted: "#f2c14e", land: "#1a2026", border: "#2c343c",
                   grid: "#262d34", text: "#6b7682", antenna: "#c7d2dc" };

  const $ = (id) => document.getElementById(id);
  const state = {
    events: [],           // every event received, oldest first
    paused: false,
    antennas: [],
    feeds: [],
    skipped: 0,
    lastId: 0,
    rateCount: 0,
    rate: 0,
    filters: null,
  };

  /* ---------------------------------------------------------------- filters */

  function parseList(text) {
    return text.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
  }

  function parsePorts(text) {
    const ranges = [];
    for (const item of parseList(text)) {
      const m = item.match(/^(\d{1,5})(?:-(\d{1,5}))?$/);
      if (!m) continue;
      const lo = +m[1], hi = m[2] ? +m[2] : lo;
      if (lo <= hi) ranges.push([lo, hi]);
    }
    return ranges;
  }

  function ipv4ToInt(ip) {
    const p = ip.split(".");
    if (p.length !== 4) return null;
    let v = 0;
    for (const x of p) {
      if (!/^\d{1,3}$/.test(x) || +x > 255) return null;
      v = v * 256 + +x;
    }
    return v;
  }

  function parseNets(text) {
    const nets = [];
    for (const item of parseList(text)) {
      const [addr, bits] = item.split("/");
      const v4 = ipv4ToInt(addr);
      if (v4 !== null) {
        const len = bits === undefined ? 32 : Math.min(32, Math.max(0, +bits || 0));
        const size = 2 ** (32 - len);
        const start = Math.floor(v4 / size) * size;
        nets.push({ v4: true, start, end: start + size - 1 });
      } else if (addr.includes(":")) {
        nets.push({ v4: false, prefix: addr.toLowerCase().replace(/::$/, ":") });
      }
    }
    return nets;
  }

  function inNets(ip, nets) {
    const v4 = ipv4ToInt(ip);
    for (const n of nets) {
      if (n.v4 && v4 !== null && v4 >= n.start && v4 <= n.end) return true;
      if (!n.v4 && v4 === null && ip.toLowerCase().startsWith(n.prefix)) return true;
    }
    return false;
  }

  function inPorts(port, ranges) {
    for (const [lo, hi] of ranges) if (port >= lo && port <= hi) return true;
    return false;
  }

  function checkedValues(container) {
    return new Set([...container.querySelectorAll("input:checked")].map((i) => i.value));
  }

  function readFilters() {
    const text = $("f-text").value.trim();
    let re = null;
    const m = text.match(/^\/(.+)\/([i]*)$/);
    if (m) {
      try { re = new RegExp(m[1], m[2] || "i"); } catch (e) { re = null; }
    }
    return {
      window: +$("f-window").value,
      antennas: checkedValues($("f-antennas")),
      kinds: checkedValues($("f-kinds")),
      protos: checkedValues($("f-proto")),
      ioc: $("f-ioc").value,
      iocFeeds: checkedValues($("f-iocfeeds")),
      ports: parsePorts($("f-ports").value),
      noports: parsePorts($("f-noports").value),
      src: parseNets($("f-src").value),
      nosrc: parseNets($("f-nosrc").value),
      cc: new Set(parseList($("f-cc").value.toUpperCase())),
      nocc: new Set(parseList($("f-nocc").value.toUpperCase())),
      asn: new Set(parseList($("f-asn").value).map((s) => +s.replace(/^as/i, ""))),
      noasn: new Set(parseList($("f-noasn").value).map((s) => +s.replace(/^as/i, ""))),
      text: re ? null : text.toLowerCase(),
      re,
      payload: $("f-payload").checked,
    };
  }

  function eventPorts(e) {
    if (e.dp !== undefined) return [e.dp];
    return (e.d && Array.isArray(e.d.ports)) ? e.d.ports : [];
  }

  function matches(e, f, now) {
    if (f.window && now - e._t > f.window * 1000) return false;
    if (!f.antennas.has(e.a)) return false;
    if (!f.kinds.has(e.k)) return false;
    if (!f.protos.has(e.p || "tcp")) return false;
    const listed = !!e.i;
    if (f.ioc === "yes" && !listed) return false;
    if (f.ioc === "no" && listed) return false;
    if (f.ioc === "yes" && f.iocFeeds.size && !e.i.some((n) => f.iocFeeds.has(n))) return false;
    if (f.ports.length || f.noports.length) {
      const ports = eventPorts(e);
      if (f.ports.length && !ports.some((p) => inPorts(p, f.ports))) return false;
      if (f.noports.length && ports.length && ports.every((p) => inPorts(p, f.noports))) return false;
    }
    if (f.src.length && !inNets(e.ip, f.src)) return false;
    if (f.nosrc.length && inNets(e.ip, f.nosrc)) return false;
    const cc = e.g && e.g.cc;
    if (f.cc.size && !f.cc.has(cc)) return false;
    if (f.nocc.size && f.nocc.has(cc)) return false;
    const asn = e.g && e.g.asn;
    if (f.asn.size && !f.asn.has(asn)) return false;
    if (f.noasn.size && f.noasn.has(asn)) return false;
    if (f.payload && e.k !== "payload" && e.k !== "decoy") return false;
    if (f.text || f.re) {
      if (e._s === undefined) e._s = (e.x + " " + JSON.stringify(e.d)).toLowerCase();
      if (f.re ? !f.re.test(e._s) : !e._s.includes(f.text)) return false;
    }
    return true;
  }

  /* ------------------------------------------------- filters <-> address bar */

  const TEXT_FIELDS = ["f-ports", "f-noports", "f-src", "f-nosrc", "f-cc", "f-nocc", "f-asn", "f-noasn", "f-text"];

  function saveToHash() {
    const q = new URLSearchParams();
    if ($("f-window").value !== "900") q.set("w", $("f-window").value);
    if ($("f-ioc").value !== "any") q.set("ioc", $("f-ioc").value);
    if ($("f-payload").checked) q.set("data", "1");
    for (const id of TEXT_FIELDS) if ($(id).value.trim()) q.set(id.slice(2), $(id).value.trim());
    for (const [id, key] of [["f-kinds", "k"], ["f-proto", "p"], ["f-antennas", "a"], ["f-iocfeeds", "feeds"]]) {
      const all = $(id).querySelectorAll("input");
      const on = [...all].filter((i) => i.checked).map((i) => i.value);
      const defaultAll = id !== "f-iocfeeds";
      if (defaultAll ? on.length !== all.length : on.length) q.set(key, on.join(","));
    }
    const text = q.toString();
    history.replaceState(null, "", text ? "#" + text : location.pathname);
  }

  function loadFromHash() {
    const q = new URLSearchParams(location.hash.slice(1));
    if (q.has("w")) $("f-window").value = q.get("w");
    if (q.has("ioc")) $("f-ioc").value = q.get("ioc");
    $("f-payload").checked = q.get("data") === "1";
    for (const id of TEXT_FIELDS) $(id).value = q.get(id.slice(2)) || "";
    for (const [id, key] of [["f-kinds", "k"], ["f-proto", "p"], ["f-antennas", "a"], ["f-iocfeeds", "feeds"]]) {
      if (!q.has(key)) continue;
      const on = new Set(q.get(key).split(","));
      for (const i of $(id).querySelectorAll("input")) i.checked = on.has(i.value);
    }
  }

  function addCheck(container, value, checked) {
    if (container.querySelector(`input[value="${CSS.escape(value)}"]`)) return;
    const label = document.createElement("label");
    const input = document.createElement("input");
    input.type = "checkbox";
    input.value = value;
    input.checked = checked;
    input.addEventListener("change", filtersChanged);
    label.append(input, " " + value);
    container.append(label);
  }

  let filterTimer = null;
  function filtersChanged() {
    clearTimeout(filterTimer);
    filterTimer = setTimeout(() => {
      state.filters = readFilters();
      saveToHash();
      rebuild();
    }, 150);
  }

  function setField(id, value, append) {
    const el = $(id);
    if (append && el.value.trim()) {
      const items = parseList(el.value);
      if (!items.includes(String(value))) items.push(String(value));
      el.value = items.join(", ");
    } else {
      el.value = String(value);
    }
    filtersChanged();
  }

  /* --------------------------------------------------------------------- map */

  const map = L.map("map", { preferCanvas: true, worldCopyJump: true, zoomControl: true,
                             minZoom: 1, maxZoom: 9, attributionControl: true }).setView([25, 10], 2);
  map.attributionControl.setPrefix(false);
  const sourceLayer = L.layerGroup().addTo(map);
  const flashLayer = L.layerGroup().addTo(map);
  const antennaLayer = L.layerGroup().addTo(map);
  const sources = new Map();  // ip -> {marker, n, last, listed, g}
  let geoAttribution = null;

  fetch("/static/vendor/countries-110m.json").then((r) => r.json()).then((world) => {
    const land = topojson.feature(world, world.objects.countries);
    // Shapes that cross the 180th meridian (Russia, Fiji) would be drawn across the whole map.
    const unwrap = (ring) => {
      if (!ring.some((p) => p[0] < -170) || !ring.some((p) => p[0] > 170)) return ring;
      return ring.map((p) => (p[0] < 0 ? [p[0] + 360, p[1]] : p));
    };
    for (const f of land.features) {
      const g = f.geometry;
      if (!g) continue;
      if (g.type === "Polygon") g.coordinates = g.coordinates.map(unwrap);
      if (g.type === "MultiPolygon") g.coordinates = g.coordinates.map((poly) => poly.map(unwrap));
    }
    L.geoJSON(land, { interactive: false,
      style: { color: COLORS.border, weight: 0.7, fillColor: COLORS.land, fillOpacity: 1 } })
      .addTo(map).bringToBack();
  }).catch(() => {});
  map.attributionControl.addAttribution("Borders: Natural Earth");

  function radius(n) { return Math.min(14, 2.5 + Math.log2(1 + n) * 1.6); }

  function upsertSource(e, weight, now, windowMs) {
    const g = e.g;
    if (!g || g.lat === undefined) return;
    let s = sources.get(e.ip);
    if (!s) {
      s = { n: 0, last: 0, listed: false, g, ip: e.ip, marker: null };
      sources.set(e.ip, s);
    }
    s.n += weight;
    s.last = Math.max(s.last, e._t);
    s.listed = s.listed || !!e.i;
    s.feeds = e.i || s.feeds;
    const color = s.listed ? COLORS.listed : COLORS.unlisted;
    const opacity = fade(now - s.last, windowMs);
    if (!s.marker) {
      s.marker = L.circleMarker([g.lat, g.lon], { radius: radius(s.n), color, weight: 1,
        fillColor: color, fillOpacity: opacity * 0.55, opacity });
      s.marker.on("click", () => setField("f-src", s.ip, false));
      s.marker.bindTooltip(() => tooltip(s), { direction: "top", sticky: true });
      sourceLayer.addLayer(s.marker);
    } else {
      s.marker.setStyle({ color, fillColor: color, opacity, fillOpacity: opacity * 0.55 });
      s.marker.setRadius(radius(s.n));
    }
  }

  function tooltip(s) {
    const place = [s.g.city, s.g.country].filter(Boolean).join(", ");
    const net = s.g.asn ? `AS${s.g.asn} ${s.g.org || ""}` : "";
    const ioc = s.feeds ? `listed: ${s.feeds.join(", ")}` : "not in IoC lists";
    return [s.ip, place, net, `${s.n} events`, ioc].filter(Boolean).map(escapeHtml).join("<br>");
  }

  function fade(age, windowMs) {
    const span = windowMs || 3600 * 1000;
    return Math.max(0.25, 1 - age / span);
  }

  function refreshFades() {
    const now = Date.now();
    const windowMs = state.filters.window * 1000;
    for (const s of sources.values()) {
      const o = fade(now - s.last, windowMs);
      s.marker && s.marker.setStyle({ opacity: o, fillOpacity: o * 0.55 });
    }
  }

  function flash(e) {
    const a = state.antennas.find((x) => x.name === e.a);
    if (!a || a.lat === null || !e.g || e.g.lat === undefined) return;
    if (flashLayer.getLayers().length > 40) return;
    const line = L.polyline([[e.g.lat, e.g.lon], [a.lat, a.lon]], { interactive: false,
      color: e.i ? COLORS.listed : COLORS.unlisted, weight: 1, opacity: 0.7 });
    flashLayer.addLayer(line);
    setTimeout(() => flashLayer.removeLayer(line), 1200);
  }

  function drawAntennas() {
    antennaLayer.clearLayers();
    for (const a of state.antennas) {
      if (a.lat === null || a.lat === undefined) continue;
      L.circleMarker([a.lat, a.lon], { radius: 5, color: COLORS.antenna, weight: 2, fillColor: "#0e1114",
        fillOpacity: 1 }).bindTooltip(escapeHtml(a.name)).addTo(antennaLayer);
    }
  }

  /* ------------------------------------------------- spectrum and waterfall */

  const spectrum = $("spectrum");
  const waterfall = $("waterfall");
  const sctx = spectrum.getContext("2d");
  const wctx = waterfall.getContext("2d");
  const SEGMENTS = [[0, 1024, 0, 0.45], [1024, 10000, 0.45, 0.75], [10000, 65536, 0.75, 1]];

  function portToX(port, width) {
    for (const [lo, hi, a, b] of SEGMENTS) {
      if (port < hi) return Math.floor((a + (port - lo) / (hi - lo) * (b - a)) * width);
    }
    return width - 1;
  }

  function xToPort(x, width) {
    const f = x / width;
    for (const [lo, hi, a, b] of SEGMENTS) {
      if (f < b) return Math.max(0, Math.round(lo + (f - a) / (b - a) * (hi - lo)));
    }
    return 65535;
  }

  function sizeCanvases() {
    for (const c of [spectrum, waterfall]) {
      const w = Math.max(200, Math.floor(c.clientWidth));
      if (c.width !== w) c.width = w;
    }
    const scale = $("scale");
    scale.replaceChildren();
    const marks = [0, 80, 443, 1024, 3389, 5900, 8080, 10000, 20000, 40000, 65535];
    for (const p of marks) {
      const s = document.createElement("span");
      s.textContent = p;
      if (p === marks[0]) s.className = "first";
      if (p === marks[marks.length - 1]) s.className = "last";
      s.style.left = (portToX(p, 1000) / 10) + "%";
      scale.append(s);
    }
  }

  // rows[i] = {t: start ms, bins: Float32Array, listed: Float32Array}, newest first
  let rows = [];

  function emptyRow(t) {
    return { t, bins: new Float32Array(spectrum.width), listed: new Float32Array(spectrum.width) };
  }

  function addToRows(e, weight) {
    const t = Math.floor(e._t / (ROW_S * 1000)) * ROW_S * 1000;
    if (!rows.length || t > rows[0].t) {
      rows.unshift(emptyRow(t));
      const max = Math.ceil(waterfall.height / ROW_PX) + 1;
      if (rows.length > max) rows.length = max;
    }
    const row = rows.find((r) => r.t === t);
    if (!row) return;
    for (const p of eventPorts(e)) {
      const x = portToX(p, row.bins.length);
      row.bins[x] += weight;
      if (e.i) row.listed[x] += weight;
    }
  }

  function intensity(v) { return Math.min(1, Math.log2(1 + v) / 6); }

  function drawWaterfall() {
    const w = waterfall.width, h = waterfall.height;
    const img = wctx.createImageData(w, h);
    const data = img.data;
    for (let i = 0; i < data.length; i += 4) { data[i] = 20; data[i + 1] = 24; data[i + 2] = 28; data[i + 3] = 255; }
    const now = Math.floor(Date.now() / (ROW_S * 1000)) * ROW_S * 1000;
    for (const row of rows) {
      const y0 = Math.round((now - row.t) / (ROW_S * 1000)) * ROW_PX;
      if (y0 >= h) continue;
      for (let x = 0; x < Math.min(w, row.bins.length); x++) {
        const v = row.bins[x];
        if (!v) continue;
        const k = intensity(v);
        let r, g, b;
        if (row.listed[x]) { r = 229; g = 72; b = 77; } else { r = 242; g = 193; b = 78; }
        const base = 0.35 + 0.65 * k;
        for (let y = y0; y < Math.min(h, y0 + ROW_PX); y++) {
          const o = (y * w + x) * 4;
          data[o] = 20 + (r - 20) * base; data[o + 1] = 24 + (g - 24) * base; data[o + 2] = 28 + (b - 28) * base;
        }
      }
    }
    wctx.putImageData(img, 0, 0);
  }

  let spectrumBins = null, spectrumListed = null;

  function drawSpectrum() {
    const w = spectrum.width, h = spectrum.height;
    sctx.clearRect(0, 0, w, h);
    sctx.fillStyle = "#14181c";
    sctx.fillRect(0, 0, w, h);
    sctx.strokeStyle = COLORS.grid;
    sctx.lineWidth = 1;
    for (const [, , a] of SEGMENTS.slice(1)) {
      sctx.beginPath(); sctx.moveTo(Math.floor(a * w) + 0.5, 0); sctx.lineTo(Math.floor(a * w) + 0.5, h); sctx.stroke();
    }
    if (!spectrumBins) return;
    let max = 1;
    for (const v of spectrumBins) if (v > max) max = v;
    const scale = (v) => Math.log2(1 + v) / Math.log2(1 + max) * (h - 6);
    for (let x = 0; x < w; x++) {
      const v = spectrumBins[x];
      if (!v) continue;
      const bh = Math.max(1, scale(v));
      sctx.fillStyle = COLORS.unlisted;
      sctx.fillRect(x, h - bh, 1, bh);
      const lv = spectrumListed[x];
      if (lv) {
        const lh = Math.max(1, scale(lv));
        sctx.fillStyle = COLORS.listed;
        sctx.fillRect(x, h - lh, 1, lh);
      }
    }
  }

  function canvasPort(ev, canvas) {
    const rect = canvas.getBoundingClientRect();
    return { port: xToPort((ev.clientX - rect.left) / rect.width * 1000, 1000), x: ev.clientX - rect.left };
  }

  for (const c of [spectrum, waterfall]) {
    c.addEventListener("mousemove", (ev) => {
      const { port, x } = canvasPort(ev, c);
      const tune = $("tune");
      tune.hidden = false;
      tune.style.left = x + "px";
      tune.textContent = "port " + port;
    });
    c.addEventListener("mouseleave", () => { $("tune").hidden = true; });
    c.addEventListener("click", (ev) => {
      const { port } = canvasPort(ev, c);
      const span = Math.max(0, Math.round(port < 1024 ? 2 : port < 10000 ? 20 : 100));
      setField("f-ports", span ? `${Math.max(0, port - span)}-${Math.min(65535, port + span)}` : port, false);
    });
  }

  /* ------------------------------------------------------- lists and tops */

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function timeOf(e) {
    const d = new Date(e._t);
    return d.toLocaleTimeString([], { hour12: false });
  }

  function td(text, cls) {
    const c = document.createElement("td");
    c.textContent = text;
    if (cls) c.className = cls;
    return c;
  }

  function renderList(matching) {
    const body = $("events");
    const frag = document.createDocumentFragment();
    const start = Math.max(0, matching.length - LIST_ROWS);
    for (let i = matching.length - 1; i >= start; i--) {
      const e = matching[i];
      const tr = document.createElement("tr");
      const ports = eventPorts(e);
      tr.append(
        td(timeOf(e), "dim"),
        td(e.ip, "src " + (e.i ? "listed" : "unlisted")),
        td(ports.length === 1 ? ports[0] : ports.length ? ports.length + " ports" : "", ""),
        td(e.k, "dim"),
        td(e.x || (e.g ? e.g.cc || "" : ""), ""),
      );
      tr.addEventListener("click", () => openDetail(e));
      frag.append(tr);
    }
    body.replaceChildren(frag);
  }

  function renderTop(id, counts, onPick, isListed) {
    const items = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 12);
    const max = items.length ? items[0][1] : 1;
    const ol = $(id);
    ol.replaceChildren(...items.map(([key, n]) => {
      const li = document.createElement("li");
      const label = document.createElement("span");
      label.textContent = key;
      const num = document.createElement("span");
      num.className = "n";
      num.textContent = n;
      const bar = document.createElement("span");
      bar.className = "bar-fill";
      bar.style.width = (n / max * 100) + "%";
      li.append(label, num, bar);
      if (isListed && isListed(key)) li.classList.add("listed");
      li.addEventListener("click", () => onPick(key));
      return li;
    }));
  }

  function renderTops(matching) {
    const ports = new Map(), cc = new Map(), asn = new Map(), src = new Map(), proto = new Map();
    const listed = new Set();
    const asnKey = new Map();
    for (const e of matching) {
      const w = weightOf(e);
      for (const p of eventPorts(e)) ports.set(p, (ports.get(p) || 0) + w);
      if (e.g && e.g.cc) {
        const k = `${e.g.cc} ${e.g.country || ""}`.trim();
        cc.set(k, (cc.get(k) || 0) + w);
      }
      if (e.g && e.g.asn) {
        const k = `AS${e.g.asn} ${e.g.org || ""}`.trim();
        asn.set(k, (asn.get(k) || 0) + w);
        asnKey.set(k, e.g.asn);
      }
      src.set(e.ip, (src.get(e.ip) || 0) + w);
      if (e.i) listed.add(e.ip);
      if (e.k === "payload" && e.d.protocol) proto.set(e.d.protocol, (proto.get(e.d.protocol) || 0) + 1);
      if (e.k === "decoy" && e.d.module) proto.set("decoy " + e.d.module, (proto.get("decoy " + e.d.module) || 0) + 1);
    }
    renderTop("top-ports", ports, (k) => setField("f-ports", k, true));
    renderTop("top-cc", cc, (k) => setField("f-cc", k.split(" ")[0], true));
    renderTop("top-asn", asn, (k) => setField("f-asn", asnKey.get(k), true));
    renderTop("top-src", src, (k) => setField("f-src", k, true), (k) => listed.has(k));
    renderTop("top-proto", proto, (k) => setField("f-text", k.replace(/^decoy /, ""), false));
  }

  function weightOf(e) {
    if (e.k !== "summary") return 1;
    let n = 0;
    for (const v of Object.values(e.d.counts || {})) n += v;
    return n || 1;
  }

  /* ------------------------------------------------------------- detail */

  let detailEvent = null;
  function openDetail(e) {
    detailEvent = e;
    $("detail-title").textContent = `${e.k} from ${e.ip}`;
    const kv = $("detail-kv");
    kv.replaceChildren();
    const rows = [
      ["Time", new Date(e._t).toString()],
      ["Antenna", `${e.a} #${e.seq}`],
      ["Destination", eventPorts(e).join(", ") + (e.p ? ` (${e.p})` : "")],
      ["Source port", e.sp],
      ["Place", e.g ? [e.g.city, e.g.country].filter(Boolean).join(", ") : "unknown"],
      ["Network", e.g && e.g.asn ? `AS${e.g.asn} ${e.g.org || ""}` : ""],
      ["IoC lists", e.i ? e.i.join(", ") : "none"],
    ];
    for (const [k, v] of rows) {
      if (v === undefined || v === "") continue;
      const dt = document.createElement("dt"); dt.textContent = k;
      const dd = document.createElement("dd"); dd.textContent = v;
      kv.append(dt, dd);
    }
    $("detail-json").textContent = JSON.stringify(e.d, null, 2);
    $("detail").showModal();
  }
  $("detail-only").addEventListener("click", () => { setField("f-src", detailEvent.ip, false); $("detail").close(); });
  $("detail-never").addEventListener("click", () => { setField("f-nosrc", detailEvent.ip, true); $("detail").close(); });

  /* ------------------------------------------------------ rebuild / update */

  let matching = [];

  function rebuild() {
    const f = state.filters;
    const now = Date.now();
    matching = state.events.filter((e) => matches(e, f, now));
    sources.clear();
    sourceLayer.clearLayers();
    rows = [];
    spectrumBins = new Float32Array(spectrum.width);
    spectrumListed = new Float32Array(spectrum.width);
    for (const e of matching) account(e, now);
    paint(true);
  }

  function account(e, now) {
    const w = weightOf(e);
    upsertSource(e, w, now, state.filters.window * 1000);
    addToRows(e, w);
    for (const p of eventPorts(e)) {
      const x = portToX(p, spectrumBins.length);
      spectrumBins[x] += w;
      if (e.i) spectrumListed[x] += w;
    }
  }

  let dirty = false;
  function paint(all) {
    if (state.paused && !all) return;
    renderList(matching);
    $("m-shown").textContent = matching.length.toLocaleString();
    $("m-sources").textContent = sources.size.toLocaleString();
    let listed = 0;
    for (const s of sources.values()) if (s.listed) listed++;
    $("m-ioc").textContent = listed.toLocaleString();
    drawSpectrum();
    drawWaterfall();
    dirty = false;
  }

  function ingest(batch) {
    const now = Date.now();
    const f = state.filters;
    for (const e of batch) {
      if (e.id <= state.lastId) continue;
      state.lastId = e.id;
      e._t = Date.parse(e.ts) || now;
      state.events.push(e);
      state.rateCount++;
      if (!state.antennas.some((a) => a.name === e.a)) {
        state.antennas.push({ name: e.a, lat: null, lon: null });
        addCheck($("f-antennas"), e.a, true);
        f.antennas.add(e.a);
      }
      for (const n of e.i || []) addFeedCheck(n);
      if (matches(e, f, now)) {
        matching.push(e);
        account(e, now);
        if (!state.paused && now - e._t < 5000) flash(e);
      }
    }
    if (state.events.length > MAX_EVENTS) {
      const drop = state.events.length - MAX_EVENTS;
      state.events.splice(0, drop);
    }
    dirty = true;
  }

  function addFeedCheck(name) {
    addCheck($("f-iocfeeds"), name, false);
  }

  // Events leave the window as time passes: trim and refresh a few times a minute.
  setInterval(() => {
    if (!state.filters.window) return;
    const limit = Date.now() - state.filters.window * 1000;
    if (matching.length && matching[0]._t < limit) rebuild();
    else refreshFades();
  }, 15000);

  setInterval(() => {
    if (dirty) paint(false);
    else if (!state.paused) drawWaterfall();
  }, 500);

  setInterval(() => {
    if (!state.paused) renderTops(matching);
  }, 2000);

  setInterval(() => {
    state.rate = state.rateCount;
    state.rateCount = 0;
    $("m-rate").textContent = state.rate.toLocaleString();
    const d = new Date();
    $("clock-local").textContent = d.toLocaleTimeString([], { hour12: false });
    $("clock-utc").textContent = "UTC " + d.toISOString().slice(11, 19);
  }, 1000);

  /* -------------------------------------------------------------- stream */

  function connect() {
    const params = new URLSearchParams({ backlog: "20000" });
    if (state.lastId) params.set("after", state.lastId);
    const es = new EventSource("/api/stream?" + params);
    es.addEventListener("batch", (m) => {
      try { ingest(JSON.parse(m.data)); } catch (err) { /* ignore a malformed batch */ }
    });
    es.addEventListener("skipped", (m) => {
      state.skipped += +m.data || 0;
      $("m-skipped").textContent = state.skipped.toLocaleString();
    });
    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED) {
        es.close();
        setTimeout(connect, 5000);
      }
    };
  }

  /* -------------------------------------------------------------- status */

  function dl(id, pairs) {
    const el = $(id);
    el.replaceChildren();
    for (const [k, v, bad] of pairs) {
      const dt = document.createElement("dt"); dt.textContent = k;
      const dd = document.createElement("dd"); dd.textContent = v;
      if (bad) dd.className = "bad";
      el.append(dt, dd);
    }
  }

  function age(ts) {
    if (!ts) return "never";
    const s = Math.round(Date.now() / 1000 - ts);
    if (s < 90) return s + " s ago";
    if (s < 5400) return Math.round(s / 60) + " min ago";
    return Math.round(s / 3600) + " h ago";
  }

  async function pollStatus() {
    try {
      const st = await (await fetch("/api/status")).json();
      state.antennas = st.antennas.map((a) => ({ name: a.name, lat: a.lat, lon: a.lon }));
      for (const a of st.antennas) addCheck($("f-antennas"), a.name, true);
      if (!state.filters) { loadFromHash(); state.filters = readFilters(); }
      for (const f of st.ioc) addFeedCheck(f.name);
      drawAntennas();
      const box = $("antennas");
      box.replaceChildren(...st.antennas.map((a) => {
        const span = document.createElement("span");
        span.className = "antenna";
        span.title = a.connected ? `connected, ${a.records} records` : (a.last_error || "not connected");
        const led = document.createElement("span");
        led.className = "led" + (a.connected ? " on" : "");
        span.append(led, a.name);
        return span;
      }));
      dl("st-antennas", st.antennas.flatMap((a) => [
        [a.name, a.connected ? "connected" : "not connected", !a.connected],
        ["  records", `${a.records.toLocaleString()} (last #${a.last_seq ?? "-"})`],
        ...(a.last_error ? [["  last error", a.last_error, true]] : []),
      ]));
      dl("st-ioc", st.ioc.flatMap((f) => [
        [f.name, `${f.entries.toLocaleString()} entries, ${age(f.updated)}`, !!f.error],
        ...(f.error ? [["  error", f.error, true]] : []),
        ...(f.license ? [["  terms", f.license]] : []),
      ]));
      dl("st-geo", [["database", st.geo.ready ? st.geo.database : "not available", !st.geo.ready]]);
      if (st.geo.attribution && st.geo.attribution !== geoAttribution) {
        if (geoAttribution) map.attributionControl.removeAttribution(geoAttribution);
        geoAttribution = st.geo.attribution;
        map.attributionControl.addAttribution(geoAttribution);
      }
    } catch (err) { /* the next poll tries again */ }
  }

  /* ---------------------------------------------------------------- setup */

  for (const k of KINDS) addCheck($("f-kinds"), k, true);
  for (const p of PROTOS) addCheck($("f-proto"), p, true);
  for (const id of ["f-window", "f-ioc", "f-payload", ...TEXT_FIELDS]) {
    $(id).addEventListener("input", filtersChanged);
    $(id).addEventListener("change", filtersChanged);
  }
  $("reset").addEventListener("click", () => { location.hash = ""; loadFromHash();
    for (const id of ["f-kinds", "f-proto", "f-antennas"]) for (const i of $(id).querySelectorAll("input")) i.checked = true;
    for (const i of $("f-iocfeeds").querySelectorAll("input")) i.checked = false;
    $("f-window").value = "900"; $("f-ioc").value = "any"; filtersChanged(); });
  $("pause").addEventListener("click", (ev) => {
    state.paused = !state.paused;
    ev.target.setAttribute("aria-pressed", String(state.paused));
    ev.target.textContent = state.paused ? "Resume" : "Pause";
    if (!state.paused) paint(true);
  });
  $("toggle-filters").addEventListener("click", () => {
    const layout = document.querySelector(".layout");
    if (window.matchMedia("(max-width: 1100px)").matches) layout.classList.toggle("show-filters");
    else layout.classList.toggle("no-filters");
    setTimeout(() => { map.invalidateSize(); sizeCanvases(); rebuild(); }, 50);
  });
  for (const tab of document.querySelectorAll(".tabs button")) {
    tab.addEventListener("click", () => {
      for (const t of document.querySelectorAll(".tabs button")) {
        const on = t === tab;
        t.setAttribute("aria-selected", String(on));
        $("tab-" + t.dataset.tab).hidden = !on;
      }
      if (tab.dataset.tab === "tops") renderTops(matching);
    });
  }
  window.addEventListener("resize", () => { map.invalidateSize(); sizeCanvases(); rebuild(); });
  window.addEventListener("hashchange", () => { loadFromHash(); filtersChanged(); });

  sizeCanvases();
  map.invalidateSize();
  window.addEventListener("load", () => map.invalidateSize());
  pollStatus().then(() => {
    if (!state.filters) { loadFromHash(); state.filters = readFilters(); }
    rebuild();
    connect();
  });
  setInterval(pollStatus, 10000);
})();
