/* Flensburg - Console. Plain JavaScript, no build step. */
(function () {
  "use strict";

  const KINDS = ["syn", "connect", "payload", "decoy", "session", "tarpit_enter", "tarpit_exit", "udp", "icmp", "summary"];
  const PROTOS = ["tcp", "udp", "icmp", "mixed"];
  const MAX_EVENTS = 60000;       // kept in the browser
  const BACKLOG = 50000;          // asked for when the page opens
  const LIST_ROWS = 250;          // rows in the live list
  const ROW_CHOICES = [1, 2, 10, 30, 60];  // seconds per waterfall row
  const ROW_PX = 2;
  const COLORS = { listed: "#e5484d", unlisted: "#f2c14e", research: "#8b98a6", land: "#1a2026",
                   border: "#2c343c", grid: "#262d34", text: "#6b7682", antenna: "#c7d2dc" };
  // Antennas: cool, muted colours that never look like "listed" or "unlisted".
  const ANTENNA_COLORS = ["#7fa7cf", "#8fbfa6", "#b39ddb", "#6fc2c4", "#c9b2a0", "#a3b4c4"];
  const HEADERS = { "X-Requested-With": "flensburg", "Content-Type": "application/json" };

  const $ = (id) => document.getElementById(id);
  // Records per source in the window, for the squelch and for deciding what to play.
  const ipCount = new Map();
  const SQUELCH_STEPS = [0, 2, 3, 5, 10, 20, 50, 100, 500];
  const VOICES = {
    syn: { wave: "sine", len: 0.03, gain: 0.05 },
    connect: { wave: "sine", len: 0.06, gain: 0.07 },
    udp: { wave: "sine", len: 0.025, gain: 0.04 },
    payload: { wave: "triangle", len: 0.09, gain: 0.11 },
    decoy: { wave: "square", len: 0.12, gain: 0.05 },
    session: { wave: "triangle", len: 0.35, gain: 0.12, octave: -1 },
    tarpit_enter: { wave: "sawtooth", len: 0.22, gain: 0.05, octave: -1 },
    tarpit_exit: { wave: "sawtooth", len: 0.1, gain: 0.03, octave: -1 },
  };
  const audio = { on: false, ctx: null, master: null, tokens: 25, last: 0 };

  const state = {
    events: [],           // every event received, oldest first
    paused: false,
    antennas: [],
    skipped: 0,
    lastId: 0,
    rateCount: 0,
    rate: 0,
    filters: null,
    alerts: [],
    unseenAlerts: 0,
    status: null,
    notes: {},           // "ip:<addr>" or "pattern:<id>" -> {label, note}
    exploits: {},        // signature id -> {name, kind, cves: [{id, kev, ...}]}
    pinnedSource: null,
    pinnedPattern: null,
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
      multi: $("f-seen").value === "multi",
      single: $("f-seen").value === "one",
      kinds: checkedValues($("f-kinds")),
      protos: checkedValues($("f-proto")),
      ioc: $("f-ioc").value,
      iocFeeds: checkedValues($("f-iocfeeds")),
      score: +$("f-score").value || 0,
      research: $("f-research").value,
      net: $("f-net").value,
      verdict: $("f-verdict").value,
      tag: $("f-tag").value.trim(),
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
      oneLine: $("f-conn").checked,
      minn: +$("f-minn").value || 0,
      maxn: +$("f-maxn").value || 0,
      label: $("f-label").value,
      exploit: $("f-exploit").value,
    };
  }

  function labelOf(ip) {
    const n = state.notes["ip:" + ip];
    return n ? n.label : "";
  }

  function eventPorts(e) {
    if (e.dp !== undefined) return [e.dp];
    return (e.d && Array.isArray(e.d.ports)) ? e.d.ports : [];
  }

  // Antennas that send raw records: their summaries repeat the same traffic, counted again.
  const rawAntennas = new Set();

  function onlySummaries(f) {
    return f.kinds.size === 1 && f.kinds.has("summary");
  }

  // Everything except "seen by more than one antenna", which needs all matching records.
  function matches(e, f, now) {
    if (f.window && now - e._t > f.window * 1000) return false;
    if (e.k === "sensor") return !perSource(f);  // a restart or other marker, not a record
    if (!f.antennas.has(e.a)) return false;
    if (!f.kinds.has(e.k)) return false;
    if (f.oneLine && e.rep) return false;
    if (e.k === "summary" && rawAntennas.has(e.a) && !onlySummaries(f)) return false;
    if (!f.protos.has(e.p || "tcp")) return false;
    const listed = !!e.i;
    if (f.ioc === "yes" && !listed) return false;
    if (f.ioc === "no" && listed) return false;
    if (f.ioc === "yes" && f.iocFeeds.size && !e.i.some((n) => f.iocFeeds.has(n))) return false;
    if (f.score && (e.sc || 0) < f.score) return false;
    if (f.research === "hide" && e.rs) return false;
    if (f.research === "only" && !e.rs) return false;
    if (f.net === "cloud" && !e.cl) return false;
    if (f.net === "nocloud" && e.cl) return false;
    if (f.net === "tor" && !e.tor) return false;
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
    if (f.payload && e.k !== "payload" && e.k !== "decoy" && e.k !== "session") return false;
    if (f.exploit) {
      const ids = e.ex || [];
      if (!ids.length) return false;
      if (f.exploit === "exploit" || f.exploit === "recon") {
        if (!ids.some((i) => state.exploits[i] && state.exploits[i].kind === f.exploit)) return false;
      } else if (f.exploit !== "any" && !ids.includes(f.exploit)) return false;
    }
    if (f.label) {
      const lab = labelOf(e.ip).toLowerCase();
      if (f.label === "*" ? !lab : f.label === "-" ? lab : lab !== f.label.toLowerCase()) return false;
    }
    if (f.text || f.re) {
      if (e._s === undefined) e._s = (e.x + " " + JSON.stringify(e.d) + (e.cr ? " " + JSON.stringify(e.cr) : "")).toLowerCase();
      if (f.re ? !f.re.test(e._s) : !e._s.includes(f.text)) return false;
    }
    return true;
  }

  /* ------------------------------------------------- filters <-> address bar */

  const TEXT_FIELDS = ["f-ports", "f-noports", "f-src", "f-nosrc", "f-cc", "f-nocc", "f-asn", "f-noasn", "f-text"];
  const CHECK_GROUPS = [["f-kinds", "k"], ["f-proto", "p"], ["f-antennas", "a"], ["f-iocfeeds", "feeds"]];

  function hashQuery() {
    const q = new URLSearchParams();
    if ($("f-window").value !== "900") q.set("w", $("f-window").value);
    if ($("f-ioc").value !== "any") q.set("ioc", $("f-ioc").value);
    if ($("f-research").value !== "show") q.set("rs", $("f-research").value);
    if ($("f-net").value) q.set("net", $("f-net").value);
    if ($("f-verdict").value) q.set("vd", $("f-verdict").value);
    if ($("f-tag").value.trim()) q.set("tag", $("f-tag").value.trim());
    if (+$("f-score").value) q.set("sc", String(+$("f-score").value));
    if ($("f-payload").checked) q.set("data", "1");
    if ($("f-conn").checked) q.set("conn", "1");
    if ($("f-seen").value === "multi") q.set("multi", "1");
    if ($("f-seen").value === "one") q.set("one", "1");
    if (+$("f-minn").value) q.set("minn", String(+$("f-minn").value));
    if (+$("f-maxn").value) q.set("maxn", String(+$("f-maxn").value));
    if ($("f-label").value) q.set("lab", $("f-label").value);
    if ($("f-exploit").value) q.set("ex", $("f-exploit").value);
    for (const id of TEXT_FIELDS) if ($(id).value.trim()) q.set(id.slice(2), $(id).value.trim());
    for (const [id, key] of CHECK_GROUPS) {
      const all = $(id).querySelectorAll("input");
      const on = [...all].filter((i) => i.checked).map((i) => i.value);
      const defaultAll = id !== "f-iocfeeds";
      if (defaultAll ? on.length !== all.length : on.length) q.set(key, on.join(","));
    }
    return q;
  }

  function saveToHash() {
    const text = hashQuery().toString();
    history.replaceState(null, "", text ? "#" + text : location.pathname);
    $("views").value = "";
  }

  function loadFromHash() {
    const q = new URLSearchParams(location.hash.slice(1));
    $("f-window").value = q.get("w") || "900";
    $("f-ioc").value = q.get("ioc") || "any";
    $("f-research").value = q.get("rs") || "show";
    $("f-net").value = q.get("net") || "";
    $("f-verdict").value = q.get("vd") || "";
    $("f-tag").value = q.get("tag") || "";
    $("f-score").value = q.get("sc") || "";
    $("f-payload").checked = q.get("data") === "1";
    $("f-conn").checked = q.get("conn") === "1";
    $("f-seen").value = q.get("multi") === "1" ? "multi" : q.get("one") === "1" ? "one" : "";
    $("f-minn").value = q.get("minn") || "";
    $("f-maxn").value = q.get("maxn") || "";
    const lab = q.get("lab") || "";
    if (lab && ![...$("f-label").options].some((o) => o.value === lab)) $("f-label").append(new Option(lab, lab));
    $("f-label").value = lab;
    $("f-exploit").value = q.get("ex") || "";
    for (const id of TEXT_FIELDS) $(id).value = q.get(id.slice(2)) || "";
    for (const [id, key] of CHECK_GROUPS) {
      const on = q.has(key) ? new Set(q.get(key).split(",")) : null;
      for (const i of $(id).querySelectorAll("input")) {
        i.checked = on ? on.has(i.value) : id !== "f-iocfeeds";
      }
    }
    syncSquelch();
  }

  function addCheck(container, value, checked, color) {
    if (container.querySelector(`input[value="${CSS.escape(value)}"]`)) return false;
    const label = document.createElement("label");
    const input = document.createElement("input");
    input.type = "checkbox";
    input.value = value;
    input.checked = checked;
    input.addEventListener("change", filtersChanged);
    label.append(input);
    if (color) {
      const dot = document.createElement("span");
      dot.className = "swatch";
      dot.style.background = color;
      label.append(dot);
    }
    label.append(" " + value);
    container.append(label);
    return true;
  }

  let filterTimer = null;
  function filtersChanged() {
    clearTimeout(filterTimer);
    filterTimer = setTimeout(() => {
      state.filters = readFilters();
      saveToHash();
      rebuild();
      if (!$("tab-actors").hidden) loadActors();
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

  /* ---------------------------------------------------------------- antennas */

  function antennaColor(name) {
    let i = state.antennas.findIndex((a) => a.name === name);
    if (i < 0) i = 0;
    return ANTENNA_COLORS[i % ANTENNA_COLORS.length];
  }

  function knowAntenna(name, lat, lon) {
    let a = state.antennas.find((x) => x.name === name);
    if (!a) {
      a = { name, lat: null, lon: null };
      state.antennas.push(a);
    }
    if (lat !== undefined) { a.lat = lat; a.lon = lon; }
    if (addCheck($("f-antennas"), name, true, antennaColor(name)) && state.filters) {
      state.filters.antennas.add(name);
    }
    return a;
  }

  /* --------------------------------------------------------------------- map */

  const map = L.map("map", { preferCanvas: true, worldCopyJump: true, zoomControl: true,
                             minZoom: 1, maxZoom: 9, attributionControl: true }).setView([25, 10], 2);
  map.attributionControl.setPrefix(false);
  // Land at the bottom, the night side over it, then the sources and the antennas.
  map.createPane("land");
  map.getPane("land").style.zIndex = 200;
  map.createPane("night");
  map.getPane("night").style.zIndex = 250;
  map.getPane("night").style.pointerEvents = "none";
  const sourceLayer = L.layerGroup().addTo(map);
  const antennaLayer = L.layerGroup().addTo(map);
  const sources = new Map();  // ip -> {marker, n, last, listed, g, rs, antennas}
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
    L.geoJSON(land, { interactive: false, pane: "land", renderer: L.canvas({ pane: "land" }),
      style: { color: COLORS.border, weight: 0.7, fillColor: COLORS.land, fillOpacity: 1 } })
      .addTo(map);
  }).catch(() => {});
  map.attributionControl.addAttribution("Borders: Natural Earth");

  function radius(n) { return Math.min(14, 2.5 + Math.log2(1 + n) * 1.6); }

  function sourceColor(s) {
    if (s.listed) return COLORS.listed;
    if (s.rs) return COLORS.research;
    return COLORS.unlisted;
  }

  function upsertSource(e, weight, now, windowMs) {
    const g = e.g;
    if (!g || !Number.isFinite(g.lat) || !Number.isFinite(g.lon)) return;
    if (g.lat === 0 && g.lon === 0) return;  // "null island": a missing geolocation
    let s = sources.get(e.ip);
    if (!s) {
      s = { n: 0, last: 0, listed: false, g, ip: e.ip, marker: null, antennas: new Set() };
      sources.set(e.ip, s);
    }
    s.n += weight;
    s.last = Math.max(s.last, e._t);
    s.listed = s.listed || !!e.i;
    s.feeds = e.i || s.feeds;
    s.sc = e.sc !== undefined ? e.sc : s.sc;
    s.rs = e.rs || s.rs;
    s.antennas.add(e.a);
    const color = sourceColor(s);
    const opacity = fade(now - s.last, windowMs);
    if (!s.marker) {
      s.marker = L.circleMarker([g.lat, g.lon], { radius: radius(s.n), color, weight: 1,
        fillColor: color, fillOpacity: opacity * 0.55, opacity });
      s.marker.on("click", () => openProfile(s.ip));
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
    const score = s.sc ? `IoC score ${s.sc}` : "";
    const rs = s.rs ? `research scanner: ${s.rs}` : "";
    const ant = `seen by ${[...s.antennas].join(", ")}`;
    const lab = labelOf(s.ip) ? `your label: ${labelOf(s.ip)}` : "";
    return [s.ip, lab, place, net, `${s.n} events`, ioc, score, rs, ant].filter(Boolean).map(escapeHtml).join("<br>");
  }

  function fade(age, windowMs) {
    const span = windowMs || 3600 * 1000;
    return Math.max(0.25, 1 - age / span);
  }

  function refreshFades() {
    const now = Date.now();
    const windowMs = state.filters.window * 1000;
    for (const [ip, s] of sources) {
      // A source whose most recent record has aged out of the window must leave the map, or
      // its marker lingers (the canvas renderer would otherwise keep showing it) until the next
      // full rebuild. Remove it here so it does not stay as a stale dot.
      if (windowMs && now - s.last > windowMs) {
        if (s.marker) sourceLayer.removeLayer(s.marker);
        sources.delete(ip);
        continue;
      }
      const o = fade(now - s.last, windowMs);
      if (s.marker) s.marker.setStyle({ opacity: o, fillOpacity: o * 0.55 });
    }
  }

  /* ---------------------------------------------------- record categories */

  // Colours and names for the eight record categories, used by the map legend and the totals.
  // The order is part of the palette: neighbours in a legend or a chart stay apart for colour-blind
  // readers. Research is grey on purpose, as context.
  const CATEGORY_COLORS = { exploit: "#e5484d", scan: "#d28e05", tarpit: "#00a888", login: "#e76624",
    probe: "#338ced", backscatter: "#e24d8b", shell: "#9887ef", research: "#8b98a6" };
  const CATEGORY_NAMES = { exploit: "exploit or malware", shell: "shell commands", login: "logins",
    probe: "probes and data", tarpit: "tarpit", backscatter: "backscatter", research: "research scanners", scan: "scans" };

  // When a record arrives, a short line flashes from its source to the antenna that heard it
  // and fades out in under a second. These are real Leaflet layers (not a raw canvas overlay),
  // so they pan and clear with the map and leave nothing behind, and each one is removed once
  // it has faded — nothing persists on the map.
  const FLASH_MS = 850, MAX_FLASHES = 160;
  const flashes = [];
  let flashFrame = null;

  function flash(e) {
    const a = state.antennas.find((x) => x.name === e.a);
    if (!a || !Number.isFinite(a.lat) || !Number.isFinite(a.lon) || !e.g) return;
    if (!Number.isFinite(e.g.lat) || !Number.isFinite(e.g.lon)) return;
    if (e.g.lat === 0 && e.g.lon === 0) return;  // "null island": a missing geolocation
    if (flashes.length >= MAX_FLASHES) {
      const old = flashes.shift();
      sourceLayer.removeLayer(old.line);
    }
    // Always straight across the map, even where the short way crosses the date line: there is one
    // world on screen, and a line that leaves it has no visible start.
    const color = CATEGORY_COLORS[e.ct] || CATEGORY_COLORS.scan;
    const line = L.polyline([[e.g.lat, e.g.lon], [a.lat, a.lon]],
      { color, weight: (e.iv || 0) >= 2 || e.wl ? 1.6 : 1, opacity: 0.6, interactive: false });
    sourceLayer.addLayer(line);
    flashes.push({ line, start: performance.now() });
    if (!flashFrame) flashFrame = requestAnimationFrame(stepFlashes);
  }

  function stepFlashes(now) {
    flashFrame = null;
    for (let i = flashes.length - 1; i >= 0; i--) {
      const f = flashes[i];
      const age = now - f.start;
      if (age >= FLASH_MS) {
        sourceLayer.removeLayer(f.line);
        flashes.splice(i, 1);
      } else {
        f.line.setStyle({ opacity: 0.6 * (1 - age / FLASH_MS) });
      }
    }
    if (flashes.length) flashFrame = requestAnimationFrame(stepFlashes);
  }

  /* --------------------------------------------------------- day and night */

  // The night side of the Earth, from the Sun's position (accurate to a fraction of a degree,
  // plenty for a map). Redrawn every five minutes.
  const nightLayer = L.layerGroup().addTo(map);

  function sunPosition(date) {
    const d = (date.getTime() / 86400000) - 10957.5;  // days since J2000.0
    const g = (357.529 + 0.98560028 * d) * Math.PI / 180;
    const q = 280.459 + 0.98564736 * d;
    const lambda = (q + 1.915 * Math.sin(g) + 0.020 * Math.sin(2 * g)) * Math.PI / 180;
    const eps = (23.439 - 0.00000036 * d) * Math.PI / 180;
    const dec = Math.asin(Math.sin(eps) * Math.sin(lambda));
    const ra = Math.atan2(Math.cos(eps) * Math.sin(lambda), Math.cos(lambda));
    const gmst = (18.697374558 + 24.06570982441908 * d) % 24;
    let lon = (ra * 180 / Math.PI) - gmst * 15;
    lon = ((lon + 540) % 360) - 180;
    return { lat: dec * 180 / Math.PI, lon };
  }

  function drawNight() {
    nightLayer.clearLayers();
    const sun = sunPosition(new Date());
    const dec = sun.lat * Math.PI / 180;
    const ring = [];
    for (let lon = -540; lon <= 540; lon += 2) {
      const ha = (lon - sun.lon) * Math.PI / 180;
      const lat = Math.atan(-Math.cos(ha) / Math.tan(dec || 1e-6)) * 180 / Math.PI;
      ring.push([lat, lon]);
    }
    const pole = dec > 0 ? -90 : 90;
    ring.push([pole, 540], [pole, -540]);
    L.polygon(ring, { interactive: false, stroke: false, fillColor: "#000", fillOpacity: 0.38,
      pane: "night", renderer: nightRenderer }).addTo(nightLayer);
  }
  const nightRenderer = L.canvas({ pane: "night" });
  drawNight();
  setInterval(drawNight, 300000);

  function renderLegend() {
    const today = (state.status && state.status.today) || {};
    const box = $("legend-arcs");
    box.replaceChildren(...Object.keys(CATEGORY_COLORS).map((ct) => {
      const item = document.createElement("span");
      item.className = "cat";
      item.title = `${CATEGORY_NAMES[ct]}: ${(today[ct] || 0).toLocaleString()} records today (UTC)`;
      const sw = document.createElement("span");
      sw.className = "dash";
      sw.style.background = CATEGORY_COLORS[ct];
      item.append(sw, `${CATEGORY_NAMES[ct]} `, Object.assign(document.createElement("b"), { textContent: (today[ct] || 0).toLocaleString() }));
      return item;
    }));
  }

  function drawAntennas() {
    antennaLayer.clearLayers();
    for (const a of state.antennas) {
      if (a.lat === null || a.lat === undefined) continue;
      L.circleMarker([a.lat, a.lon], { radius: 6, color: antennaColor(a.name), weight: 2,
        fillColor: "#0e1114", fillOpacity: 1 }).bindTooltip(escapeHtml(a.name)).addTo(antennaLayer);
    }
  }

  /* ------------------------------------------------- spectrum and waterfall */

  const spectrum = $("spectrum");
  const waterfall = $("waterfall");
  const sctx = spectrum.getContext("2d");
  const wctx = waterfall.getContext("2d");
  const SEGMENTS = [[0, 1024, 0, 0.45], [1024, 10000, 0.45, 0.75], [10000, 65536, 0.75, 1]];

  // The port axis: three linear segments (well-known, registered, high) on the full view; a
  // zoomed view shows a slice of that same axis, so the picture does not jump when zooming.
  const view = { lo: 0, hi: 65535 };
  function seg(port) {
    for (const [lo, hi, a, b] of SEGMENTS) {
      if (port < hi) return a + (port - lo) / (hi - lo) * (b - a);
    }
    return 1;
  }
  function unseg(f) {
    for (const [lo, hi, a, b] of SEGMENTS) {
      if (f < b) return lo + (f - a) / (b - a) * (hi - lo);
    }
    return 65535;
  }
  function zoomed() { return view.lo > 0 || view.hi < 65535; }

  // -1 when the port is outside the view.
  function portToX(port, width) {
    if (port < view.lo || port > view.hi) return -1;
    const f0 = seg(view.lo), f1 = seg(view.hi + 1);
    return Math.min(width - 1, Math.floor((seg(port) - f0) / (f1 - f0) * width));
  }

  // The pixel columns a port covers: one on the full view, more when zoomed in.
  function portSpan(port, width) {
    const x0 = portToX(port, width);
    if (x0 < 0) return null;
    const next = port + 1 > view.hi ? width : portToX(port + 1, width);
    return [x0, Math.max(x0 + 1, Math.min(width, next < 0 ? width : next))];
  }

  function xToPort(x, width) {
    const f0 = seg(view.lo), f1 = seg(view.hi + 1);
    return Math.max(0, Math.min(65535, Math.floor(unseg(f0 + Math.max(0, x) / width * (f1 - f0)))));
  }

  // A few well-known services, for the hover label.
  const PORT_NAMES = { 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 81: "http-alt",
    110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios", 139: "netbios", 143: "imap", 161: "snmp",
    389: "ldap", 443: "https", 445: "smb", 465: "smtps", 502: "modbus", 554: "rtsp", 587: "submission", 631: "ipp",
    993: "imaps", 995: "pop3s", 1080: "socks", 1433: "mssql", 1521: "oracle", 1723: "pptp", 1883: "mqtt",
    1900: "ssdp", 2222: "ssh-alt", 2323: "telnet-alt", 2375: "docker", 2376: "docker-tls", 3306: "mysql",
    3389: "rdp", 4444: "metasploit", 5060: "sip", 5432: "postgres", 5555: "adb", 5900: "vnc", 5985: "winrm",
    6379: "redis", 7547: "tr-069", 8000: "http-alt", 8080: "http-proxy", 8443: "https-alt", 8728: "mikrotik",
    8888: "http-alt", 9000: "http-alt", 9200: "elasticsearch", 11211: "memcached", 20000: "dnp3",
    27017: "mongodb", 37215: "huawei-upnp", 44818: "ethernet/ip", 47808: "bacnet", 52869: "upnp" };
  function portLabel(lo, hi) {
    if (lo === hi) return `port ${lo}${PORT_NAMES[lo] ? " " + PORT_NAMES[lo] : ""}`;
    const named = Object.keys(PORT_NAMES).map(Number).filter((p) => p >= lo && p <= hi);
    return `ports ${lo}–${hi}${named.length === 1 ? ` (${named[0]} ${PORT_NAMES[named[0]]})` : ""}`;
  }

  const WL_NAMES = { resolver: "public DNS resolver", sinkhole: "sinkhole", service: "well-known service", vpn: "VPN/relay", hosting: "data centre", other: "warninglist" };
  const WL_ABOUT = {
    resolver: "A public DNS resolver does not scan: a SYN from it is forged, a DNS answer from it is reflection (MISP warninglists).",
    sinkhole: "A sinkhole run by researchers or law enforcement: it does not scan (MISP warninglists).",
    service: "A well-known service: traffic from it is unexpected (MISP warninglists).",
    vpn: "A VPN exit or iCloud Private Relay: many people share this address (MISP warninglists).",
    hosting: "A data-centre network: a rented server (MISP warninglists).",
  };
  const DECOY_VOLATILE = /challenge|response|session|nonce|salt|^time|timestamp|^id$/i;

  function sizeCanvases() {
    for (const c of [spectrum, waterfall]) {
      const w = Math.max(200, Math.floor(c.clientWidth));
      if (c.width !== w) c.width = w;
    }
    const scale = $("scale");
    scale.replaceChildren();
    $("tune").style.top = (spectrum.offsetTop + 2) + "px";
    $("brush").style.top = spectrum.offsetTop + "px";
    const width = Math.max(1, scale.clientWidth || spectrum.clientWidth || 1000);
    let marks;
    if (!zoomed()) {
      marks = [0, 80, 443, 1024, 3389, 5900, 8080, 10000, 20000, 40000, 65535];
    } else {
      // Round numbers spread over the view, plus well-known ports that fall in it.
      const set = new Set([view.lo, view.hi]);
      const n = Math.max(2, Math.floor(width / 70));
      for (let i = 1; i < n; i++) {
        const a = xToPort((i - 0.5) / n * 1000, 1000), b = xToPort((i + 0.5) / n * 1000, 1000);
        const span = Math.max(1, b - a);
        const step = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000].find((x) => x >= span / 2) || 10000;
        set.add(Math.round(xToPort(i / n * 1000, 1000) / step) * step);
      }
      for (const p of Object.keys(PORT_NAMES).map(Number)) if (p > view.lo && p < view.hi && view.hi - view.lo < 3000) set.add(p);
      marks = [...set].filter((p) => p >= view.lo && p <= view.hi).sort((x, y) => x - y);
    }
    // Labels closer than their own width would run into each other ("1000020000"): keep the
    // ends and drop the inner ones that do not fit.
    const room = (p) => 8 * String(p).length + 10;  // about a monospace digit at 11 px, plus a gap
    const at = (p) => Math.max(0, portToX(p, 1000)) / 1000 * width;
    const last = marks[marks.length - 1];
    let prev = null;
    for (const p of marks) {
      if (prev !== null && p !== last && (at(p) - at(prev) < (room(prev) + room(p)) / 2
          || at(last) - at(p) < (room(p) + room(last)) / 2)) continue;
      const s = document.createElement("span");
      s.textContent = p;
      if (p === marks[0]) s.className = "first";
      if (p === last) s.className = "last";
      s.style.left = (Math.max(0, portToX(p, 1000)) / 10) + "%";
      scale.append(s);
      prev = p;
    }
  }

  // rows[i] = {t: start ms, bins, listed}, newest first
  let rows = [];

  function emptyRow(t) {
    return { t, bins: new Float32Array(spectrum.width), listed: new Float32Array(spectrum.width) };
  }

  function addToRows(e, weight) {
    const t = Math.floor(e._t / (rowS * 1000)) * rowS * 1000;
    if (!rows.length || t > rows[0].t) {
      rows.unshift(emptyRow(t));
      const max = Math.ceil(waterfall.height / ROW_PX) + 1;
      if (rows.length > max) rows.length = max;
    }
    const row = rows.find((r) => r.t === t);
    if (!row) return;
    for (const p of eventPorts(e)) {
      const span = portSpan(p, row.bins.length);
      if (!span) continue;
      for (let x = span[0]; x < span[1]; x++) {
        row.bins[x] += weight;
        if (e.i) row.listed[x] += weight;
      }
    }
  }

  function intensity(v) { return Math.min(1, Math.log2(1 + v) / 6); }

  function drawWaterfall() {
    const w = waterfall.width, h = waterfall.height;
    const img = wctx.createImageData(w, h);
    const data = img.data;
    for (let i = 0; i < data.length; i += 4) { data[i] = 20; data[i + 1] = 24; data[i + 2] = 28; data[i + 3] = 255; }
    const now = Math.floor(Date.now() / (rowS * 1000)) * rowS * 1000;
    for (const row of rows) {
      const y0 = Math.round((now - row.t) / (rowS * 1000)) * ROW_PX;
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
    for (const [lo] of SEGMENTS.slice(1)) {
      const x = portToX(lo, w);
      if (x <= 0) continue;
      sctx.beginPath(); sctx.moveTo(x + 0.5, 0); sctx.lineTo(x + 0.5, h); sctx.stroke();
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

  function canvasX(ev, canvas) {
    const rect = canvas.getBoundingClientRect();
    return { f: Math.max(0, Math.min(1, (ev.clientX - rect.left) / rect.width)), x: ev.clientX - rect.left, y: ev.clientY - rect.top, rect };
  }
  // The ports one pixel column covers.
  function columnPorts(f, canvas) {
    const w = canvas.width;
    const x = Math.floor(f * w);
    const lo = xToPort(x, w);
    const hi = Math.max(lo, xToPort(x + 1, w) - 1);
    return [lo, hi];
  }

  let rowS = 2;
  try { rowS = ROW_CHOICES.includes(+localStorage.getItem("wfRow")) ? +localStorage.getItem("wfRow") : 2; } catch (err) { /* storage unavailable */ }

  function setView(lo, hi) {
    lo = Math.max(0, Math.floor(lo));
    hi = Math.min(65535, Math.ceil(hi));
    if (hi - lo < 8) {  // no closer than eight ports
      const mid = (lo + hi) / 2;
      lo = Math.max(0, Math.floor(mid - 4)); hi = Math.min(65535, lo + 8);
    }
    view.lo = lo; view.hi = hi;
    $("zoom-range").textContent = zoomed() ? portLabel(lo, hi) : "all ports";
    $("zoom-reset").disabled = !zoomed();
    sizeCanvases();
    rebuild();
  }

  // Zoom by ``factor`` (< 1 in) keeping the port under fraction ``f`` of the width in place.
  function zoomAt(f, factor) {
    const f0 = seg(view.lo), f1 = seg(view.hi + 1);
    const at = f0 + f * (f1 - f0);
    let span = (f1 - f0) * factor;
    span = Math.min(1, span);
    let a = at - f * span, b = a + span;
    if (a < 0) { b -= a; a = 0; }
    if (b > 1) { a -= b - 1; b = 1; }
    setView(unseg(Math.max(0, a)), b >= 1 ? 65535 : unseg(b) - 1);
  }

  const tuneEl = $("tune");
  const brush = $("brush");
  let drag = null;  // {canvas, startF, startView, moved, mode}
  let inspectTimer = 0;

  function showTune(ev, c) {
    const { f, x, y } = canvasX(ev, c);
    const [lo, hi] = columnPorts(f, c);
    let text = portLabel(lo, hi);
    if (c === waterfall) {
      const rowsBack = Math.floor(y / ROW_PX * (waterfall.height / waterfall.clientHeight));
      const now = Math.floor(Date.now() / (rowS * 1000)) * rowS * 1000;
      const t = now - rowsBack * rowS * 1000;
      const row = rows.find((r) => r.t === t);
      const xi = Math.floor(f * waterfall.width);
      const n = row && row.bins[xi] ? Math.round(row.bins[xi]) : 0;
      text += ` · ${new Date(t).toLocaleTimeString([], { hour12: false })}${n ? ` · ${n} record${n > 1 ? "s" : ""}` : ""}`;
    } else if (spectrumBins) {
      const n = Math.round(spectrumBins[Math.floor(f * spectrum.width)] || 0);
      if (n) text += ` · ${n.toLocaleString()} in the window`;
    }
    tuneEl.hidden = false;
    tuneEl.style.left = x + "px";
    tuneEl.textContent = text;
  }

  // What is under a click: the records of that column (and that row, on the waterfall).
  function inspect(ev, c) {
    const { f, x, y } = canvasX(ev, c);
    const [lo, hi] = columnPorts(f, c);
    let from = 0, to = Infinity, when = "in the window";
    if (c === waterfall) {
      const rowsBack = Math.floor(y / ROW_PX * (waterfall.height / waterfall.clientHeight));
      const now = Math.floor(Date.now() / (rowS * 1000)) * rowS * 1000;
      from = now - rowsBack * rowS * 1000;
      to = from + rowS * 1000;
      when = `${new Date(from).toLocaleTimeString([], { hour12: false })}, ${rowS} s`;
    }
    const hits = matching.filter((e) => e._t >= from && e._t < to && eventPorts(e).some((p) => p >= lo && p <= hi));
    const bySrc = new Map(), byPort = new Map(), byKind = new Map();
    for (const e of hits) {
      bySrc.set(e.ip, (bySrc.get(e.ip) || 0) + 1);
      for (const p of eventPorts(e)) if (p >= lo && p <= hi) byPort.set(p, (byPort.get(p) || 0) + 1);
      byKind.set(e.k, (byKind.get(e.k) || 0) + 1);
    }
    const box = $("cell");
    const head = document.createElement("div");
    head.className = "cell-head";
    head.append(Object.assign(document.createElement("b"), { textContent: portLabel(lo, hi) }), ` · ${when} · ${hits.length} records, ${bySrc.size} sources`);
    const close = Object.assign(document.createElement("button"), { className: "link", type: "button", textContent: "×", title: "Close" });
    close.addEventListener("click", () => { box.hidden = true; });
    head.append(" ", close);
    const actions = document.createElement("div");
    actions.className = "cell-actions";
    const btn = (label, fn) => { const b = Object.assign(document.createElement("button"), { className: "btn small", type: "button", textContent: label }); b.addEventListener("click", () => { box.hidden = true; fn(); }); return b; };
    actions.append(
      btn(lo === hi ? `Filter on ${lo}` : `Filter on ${lo}-${hi}`, () => setField("f-ports", lo === hi ? lo : `${lo}-${hi}`, false)),
      btn("Zoom here", () => setView(Math.max(0, lo - (hi - lo + 1) * 20), Math.min(65535, hi + (hi - lo + 1) * 20))));
    const lists = document.createElement("div");
    lists.className = "cell-lists";
    const ports = document.createElement("ol");
    ports.className = "tops";
    ports.append(...[...byPort.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([p, n]) => li(`${p}${PORT_NAMES[p] ? " " + PORT_NAMES[p] : ""}`, n, () => { box.hidden = true; setField("f-ports", p, false); })));
    const srcs = document.createElement("ol");
    srcs.className = "tops";
    srcs.append(...[...bySrc.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([ip, n]) => {
      const last = hits.filter((e) => e.ip === ip).pop();
      return li(`${ip}${last && last.ac ? " ⚑" : ""}${last && last.rs ? " · " + last.rs : ""}`, n, () => { box.hidden = true; openDetail(last); }, last && last.i ? "listed" : "");
    }));
    lists.append(ports, srcs);
    const kinds = Object.assign(document.createElement("div"), { className: "hint", textContent: [...byKind.entries()].map(([k, n]) => `${k} ${n}`).join(" · ") });
    box.replaceChildren(head, kinds, actions, ...(hits.length ? [lists] : []));
    box.hidden = false;
    const parent = box.parentElement.getBoundingClientRect();
    const cx = c.getBoundingClientRect().left - parent.left + x;
    box.style.left = Math.max(4, Math.min(parent.width - 330, cx - 160)) + "px";
    box.style.top = (c.getBoundingClientRect().top - parent.top + Math.min(y + 12, c.clientHeight - 20)) + "px";
  }

  for (const c of [spectrum, waterfall]) {
    c.addEventListener("mousemove", (ev) => {
      if (drag && drag.canvas === c) {
        const { f, x } = canvasX(ev, c);
        if (Math.abs(x - drag.startX) > 4) drag.moved = true;
        if (!drag.moved) return;
        if (drag.mode === "select") {
          const a = Math.min(drag.startX, x), b = Math.max(drag.startX, x);
          brush.hidden = false;
          brush.style.left = a + "px";
          brush.style.width = (b - a) + "px";
          tuneEl.hidden = false;
          tuneEl.style.left = x + "px";
          tuneEl.textContent = portLabel(...[xToPort(Math.min(drag.startF, f) * 1000, 1000), xToPort(Math.max(drag.startF, f) * 1000, 1000)]);
        } else {
          // Pan: move the view by the distance dragged.
          const f0 = seg(drag.view.lo), f1 = seg(drag.view.hi + 1);
          let shift = (drag.startF - f) * (f1 - f0);
          shift = Math.max(-f0, Math.min(1 - f1, shift));
          view.lo = Math.floor(unseg(f0 + shift));
          view.hi = Math.min(65535, Math.ceil(unseg(f1 + shift)) - 1);
          if (!drag.pending) {
            drag.pending = true;
            requestAnimationFrame(() => { if (drag) drag.pending = false; setView(view.lo, view.hi); });
          }
        }
        return;
      }
      showTune(ev, c);
    });
    c.addEventListener("mouseleave", () => { if (!drag) tuneEl.hidden = true; });
    c.addEventListener("mousedown", (ev) => {
      if (ev.button !== 0) return;
      const { f, x } = canvasX(ev, c);
      // On the spectrum, or with Shift, dragging selects ports to zoom on; on a zoomed
      // waterfall it moves the view.
      const mode = c === spectrum || ev.shiftKey || !zoomed() ? "select" : "pan";
      drag = { canvas: c, startF: f, startX: x, moved: false, mode, view: { ...view } };
      ev.preventDefault();
    });
    c.addEventListener("wheel", (ev) => {
      ev.preventDefault();
      const { f } = canvasX(ev, c);
      if (ev.ctrlKey || ev.altKey) {
        // Time: a longer or shorter waterfall row.
        const i = ROW_CHOICES.indexOf(rowS) + (ev.deltaY > 0 ? 1 : -1);
        if (i >= 0 && i < ROW_CHOICES.length) setRow(ROW_CHOICES[i]);
        return;
      }
      zoomAt(f, ev.deltaY > 0 ? 1.3 : 1 / 1.3);
    }, { passive: false });
    c.addEventListener("dblclick", () => { clearTimeout(inspectTimer); $("cell").hidden = true; setView(0, 65535); });
  }
  window.addEventListener("mouseup", (ev) => {
    if (!drag) return;
    const d = drag;
    drag = null;
    brush.hidden = true;
    if (!d.moved) {
      // Wait a moment: a double click resets the zoom and opens nothing.
      const at = { clientX: ev.clientX, clientY: ev.clientY };
      clearTimeout(inspectTimer);
      inspectTimer = setTimeout(() => inspect(at, d.canvas), 260);
      return;
    }
    if (d.mode === "select") {
      const { f } = canvasX(ev, d.canvas);
      const a = Math.min(d.startF, f), b = Math.max(d.startF, f);
      if (b - a > 0.003) setView(xToPort(a * 1000, 1000), xToPort(b * 1000, 1000));
    }
  });
  window.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") $("cell").hidden = true;
  });

  function setRow(s) {
    rowS = s;
    $("zoom-row").value = String(s);
    try { localStorage.setItem("wfRow", String(s)); } catch (err) { /* storage unavailable */ }
    rebuild();
  }
  $("zoom-in").addEventListener("click", () => zoomAt(0.5, 1 / 2));
  $("zoom-out").addEventListener("click", () => zoomAt(0.5, 2));
  $("zoom-reset").addEventListener("click", () => setView(0, 65535));
  $("zoom-row").value = String(rowS);
  $("zoom-row").addEventListener("change", () => setRow(+$("zoom-row").value));
  for (const [label, lo, hi] of [["well-known", 0, 1023], ["registered", 1024, 9999], ["high", 10000, 65535]]) {
    const b = Object.assign(document.createElement("button"), { className: "btn small", type: "button", textContent: label, title: `ports ${lo}–${hi}` });
    b.addEventListener("click", () => setView(lo, hi));
    $("zoom-presets").append(b);
  }

  /* ------------------------------------------------------- lists and tops */

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function timeOf(ms) {
    return new Date(ms).toLocaleTimeString([], { hour12: false });
  }

  function td(text, cls) {
    const c = document.createElement("td");
    c.textContent = text;
    if (cls) c.className = cls;
    return c;
  }

  function tdSource(e) {
    const c = td(e.ip, "src " + (e.i ? "listed" : e.rs ? "research" : "unlisted"));
    const lab = labelOf(e.ip);
    if (lab) {
      const tag = document.createElement("span");
      tag.className = "tag";
      tag.textContent = lab;
      c.append(" ", tag);
    }
    return c;
  }

  function exploitName(id) {
    const x = state.exploits[id];
    return x ? x.name : id;
  }

  function isKev(id) {
    const x = state.exploits[id];
    return !!(x && x.cves.some((c) => c.kev));
  }

  // Interest: icons and sentences for the reasons the console gives with each record.
  function fmtHeld(s) {
    return s >= 3600 ? `${(s / 3600).toFixed(1)} h` : s >= 60 ? `${Math.round(s / 60)} min` : `${s} s`;
  }
  const FAMILY_NAMES = { mirai: "Mirai", gafgyt: "Gafgyt / Bashlite", mozi: "Mozi", hajime: "Hajime", kaiten: "Kaiten / Tsunami", miner: "cryptominer" };
  const WHY_ICON = { watched: "🚨", family: "🧬", held: "⏳", again: "⟳", new: "★", back: "↺", exploit: "⚡", kev: "", probe: "⌕", login: "🔑", shell: "⌨",
    dropper: "⬇", targeted: "🎯", newpattern: "◆", group: "⛓", tool: "🛠", backscatter: "↩", actor: "⚑" };
  // Which reasons to show when there is room for two: what was done to the antenna first, then who
  // did it, then how it compares with others.
  const WHY_RANK = ["watched", "targeted", "exploit", "family", "dropper", "shell", "login", "backscatter",
    "actor", "held", "tool", "newpattern", "group", "probe", "again", "back", "new"];
  const COMMON_TOOL_NAMES = new Set(["masscan-like", "crafted", "nmap-syn", "zgrab", "go", "python", "curl", "lzr"]);

  function whyText(code) {
    const [k, ...rest] = code.split(":");
    const v = rest.join(":");
    switch (k) {
      case "new": return "first time this source is seen";
      case "back": return `back after ${v} days away`;
      case "exploit": return `known exploit: ${exploitName(v)}`;
      case "kev": return "its CVE is in CISA KEV";
      case "probe": return `probe: ${exploitName(v)}`;
      case "login": return "tried to log in";
      case "shell": return "typed commands in the shell";
      case "dropper": return "tries to download and run a program";
      case "repeat": return "an identical session already seen from this source";
      case "targeted": return "password made for this antenna";
      case "newpattern": return `starts a ${KIND_LABELS[v] || v} pattern never seen before`;
      case "group": return `shares a distinctive pattern with ${v} sources`;
      case "tool": return `tool: ${v}`;
      case "held": return `stayed ${fmtHeld(+v)} in the tarpit`;
      case "again": return `back in the tarpit ${v} times this hour`;
      case "family": return `bot family: ${(FAMILY_NAMES[v] || v)}`;
      case "watched": return "a watched address";
      case "noise": return "declared research scanner";
      case "actor": return v === "new" ? "a new address of a tracked actor" : "a tracked actor";
      case "backscatter": return v === "reflection"
        ? "a response nobody here asked for: your address is the target of a reflection attack (the source is a reflector)"
        : "an error about a packet 'from' you that you never sent: your address is used as a forged source";
      default: return code;
    }
  }

  function whySentence(e) {
    return (e.why || []).filter((w) => w !== "noise").map(whyText).join(" · ");
  }

  function whyIcons(e, limit) {
    const kinds = [...new Set((e.why || []).map((w) => w.split(":")[0]))].filter((k) => WHY_ICON[k]);
    const rank = (k) => (WHY_RANK.indexOf(k) + 1) || 99;
    kinds.sort((a, b) => rank(a) - rank(b));
    return kinds.slice(0, limit || kinds.length).map((k) => WHY_ICON[k]).join("");
  }

  function tdInterest(e) {
    const c = document.createElement("td");
    c.className = "iv iv" + (e.iv || 0);
    c.textContent = e.iv ? "●".repeat(e.iv) : "";
    return c;
  }

  // What tells this record apart, most telling first; a tracked actor's name before it.
  function detailText(e) {
    const base = detailTextBase(e);
    return e.ac ? `⚑ ${e.ac[1]}${base ? " · " + base : ""}` : base;
  }

  function detailTextBase(e) {
    if (e.k === "session" || e.k === "payload" || e.k === "decoy") return e.x || "";
    const tool = (e.tg || []).find((t) => t.startsWith("tool:") && !COMMON_TOOL_NAMES.has(t.slice(5)));
    const parts = [];
    if (tool) parts.push(tool.slice(5));
    if (e.k === "syn" && e.np > 1) parts.push(`port #${e.np}`);
    parts.push(e.x || (e.rs ? e.rs : e.g ? e.g.cc || "" : ""));
    return parts.filter(Boolean).join(" · ");
  }

  function tdDetail(e) {
    const c = td(detailText(e), "");
    // Two at most, so that the detail itself can be read; the bar above the list has them all.
    const icons = whyIcons(e, 2);
    if (icons) {
      const s = document.createElement("span");
      s.className = "why" + ((e.why || []).includes("kev") ? " kev" : "");
      s.textContent = icons;
      s.title = whySentence(e);
      c.prepend(s, " ");
    }
    if (e.ex && e.ex.length) {
      const tag = document.createElement("span");
      const kev = e.ex.some(isKev);
      tag.className = "tag " + (kev ? "kev" : "ex");
      tag.textContent = exploitName(e.ex[0]);
      c.prepend(tag, " ");
    }
    return c;
  }

  let groupRepeats = false;
  let dimNoise = true;

  function rowClass(e) {
    if (e.k === "sensor") return "sysmark";
    if (e.wl) return "hot hot3 watched";
    if ((e.iv || 0) >= 2) return "hot" + (e.iv >= 3 ? " hot3" : "");
    if (dimNoise && !e.iv && (e.rs || e.k === "syn" || e.k === "summary")) return "quiet";
    return "";
  }

  // One row per source: the newest record, with how many and which ports since.
  function groupedRows(list) {
    const groups = new Map();
    const order = [];
    for (let i = list.length - 1; i >= 0 && order.length < LIST_ROWS; i--) {
      const e = list[i];
      let g = groups.get(e.ip);
      if (!g) {
        g = { e, n: 0, ports: new Set(), iv: 0, why: new Set(), kinds: new Set() };
        groups.set(e.ip, g);
        order.push(g);
      }
      g.n += 1;
      for (const p of eventPorts(e)) g.ports.add(p);
      g.kinds.add(e.k);
      if ((e.iv || 0) > g.iv) g.iv = e.iv;
      for (const w of e.why || []) g.why.add(w);
    }
    return order;
  }

  // While the pointer is on the list it holds still, so a row can be read and its reasons shown
  // in the bar above without waiting for a tooltip.
  let listHeld = false;
  let listPending = false;

  function showWhy(e) {
    const bar = $("why-bar");
    if (!e) { bar.textContent = listHeld ? "held while you are on the list" : ""; return; }
    const why = whySentence(e);
    bar.textContent = [e.ip, [whyIcons(e), why || "nothing stands out"].filter(Boolean).join(" ")].join(" · ");
    bar.title = why;
    bar.classList.toggle("has", !!why);
  }

  function renderList(list) {
    if (listHeld) { listPending = true; return; }
    listPending = false;
    const body = $("events");
    const frag = document.createDocumentFragment();
    if (groupRepeats) {
      for (const g of groupedRows(list.slice(-5000))) {
        const e = { ...g.e, iv: g.iv, why: [...g.why] };
        const tr = document.createElement("tr");
        const ant = document.createElement("td");
        const sw = document.createElement("span");
        sw.className = "swatch";
        sw.style.background = antennaColor(e.a);
        ant.append(sw);
        const ports = [...g.ports];
        tr.append(ant, tdInterest(e), td(timeOf(e._t), "dim"), tdSource(e),
          td(ports.length === 1 ? ports[0] : ports.length ? `${ports.length} ports` : "", ""),
          td(g.n > 1 ? `×${g.n}` : e.k, "dim"), tdDetail(e));
        const cls = rowClass(e);
        if (cls) tr.className = cls;
        tr.addEventListener("mouseenter", () => showWhy(e));
        tr.addEventListener("click", () => openDetail(g.e));
        tr.tabIndex = frag.childNodes.length ? -1 : 0;
        frag.append(tr);
      }
      body.replaceChildren(frag);
      return;
    }
    list = list.slice(-LIST_ROWS).sort((a, b) => a._t - b._t || a.id - b.id);
    const start = 0;
    for (let i = list.length - 1; i >= start; i--) {
      const e = list[i];
      const tr = document.createElement("tr");
      const cls = rowClass(e);
      if (cls) tr.className = cls;
      tr.addEventListener("mouseenter", () => showWhy(e));
      const ports = eventPorts(e);
      const ant = document.createElement("td");
      const sw = document.createElement("span");
      sw.className = "swatch";
      sw.style.background = antennaColor(e.a);
      sw.title = e.a;
      ant.append(sw);
      tr.append(
        ant,
        tdInterest(e),
        td(timeOf(e._t), "dim"),
        tdSource(e),
        td(ports.length === 1 ? ports[0] : ports.length ? ports.length + " ports" : "", ""),
        td(e.k, "dim"),
        tdDetail(e),
      );
      tr.addEventListener("click", () => openDetail(e));
      tr.tabIndex = frag.childNodes.length ? -1 : 0;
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
      pressable(li, () => onPick(key));
      return li;
    }));
  }

  function renderTops(list) {
    const ports = new Map(), cc = new Map(), asn = new Map(), src = new Map(), proto = new Map(), rs = new Map();
    const listed = new Set();
    const asnKey = new Map();
    const tagSources = new Map();
    for (const e of list) {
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
      for (const t of e.tg || []) {
        let s = tagSources.get(t);
        if (!s) { s = new Set(); tagSources.set(t, s); }
        s.add(e.ip);
      }
      if (e.rs) rs.set(e.rs, (rs.get(e.rs) || 0) + w);
      if (e.i) listed.add(e.ip);
      if (e.k === "payload" && e.d.protocol) proto.set(e.d.protocol, (proto.get(e.d.protocol) || 0) + 1);
      if (e.k === "decoy" && e.d.module) proto.set("decoy " + e.d.module, (proto.get("decoy " + e.d.module) || 0) + 1);
    }
    renderTop("top-ports", ports, (k) => setField("f-ports", k, true));
    renderTop("top-cc", cc, (k) => setField("f-cc", k.split(" ")[0], true));
    renderTop("top-asn", asn, (k) => openNetwork({ asn: asnKey.get(k) }));
    renderTop("top-src", src, (k) => setField("f-src", k, true), (k) => listed.has(k));
    renderTop("top-rs", rs, () => { $("f-research").value = "only"; filtersChanged(); });
    const tagCounts = new Map([...tagSources.entries()].map(([t, s]) => [t, s.size]));
    learnTags([...tagCounts.keys()]);
    renderTop("top-tags", new Map([...tagCounts.entries()].map(([t, n]) => [tagLabel(t), n])),
      (k) => setField("f-tag", tagByLabel.get(k) || k, false));
    renderTop("top-proto", proto, (k) => setField("f-text", k.replace(/^decoy /, ""), false));
  }

  function weightOf(e) {
    if (e.k !== "summary") return 1;
    let n = 0;
    for (const v of Object.values(e.d.counts || {})) n += v;
    return n || 1;
  }

  /* ------------------------------------------------------------- detail */

  function fillKv(el, pairs) {
    el.replaceChildren();
    for (const [k, v, cls] of pairs) {
      if (v === undefined || v === null || v === "") continue;
      const dt = document.createElement("dt"); dt.textContent = k;
      const dd = document.createElement("dd"); dd.textContent = v;
      if (cls) dd.className = cls;
      el.append(dt, dd);
    }
  }

  let detailEvent = null;
  let detailHistory = null;
  let currentProfile = null;

  // A link that opens the bytes in CyberChef, decoded from Base64. The data travels in the
  // part of the address after "#", which browsers never send to the server: CyberChef works
  // on it inside the browser.
  function chefLink(b64) {
    const base = state.status && state.status.cyberchef;
    if (!base || !b64) return null;
    const input = btoa(b64).replace(/=+$/, "");
    const recipe = "From_Base64('A-Za-z0-9%2B/%3D',true)";
    return Object.assign(document.createElement("a"), {
      className: "chef", href: `${base.replace(/#.*$/, "")}#recipe=${recipe}&input=${encodeURIComponent(input)}`,
      target: "_blank", rel: "noopener noreferrer", textContent: "CyberChef",
      title: "Open these bytes in CyberChef (it works inside your browser)",
    });
  }

  function extLinks(nav, links) {
    nav.replaceChildren(Object.assign(document.createElement("span"), { className: "hint", textContent: "Elsewhere:" }),
      ...links.map(([label, href]) => Object.assign(document.createElement("a"), { href, textContent: label, target: "_blank", rel: "noopener noreferrer" })));
  }

  async function loadRipe() {
    const cp = currentProfile;
    if (!cp) return null;
    $("ripe-box").hidden = false;
    $("ripe-note").textContent = "Asking RIPEstat…";
    $("ripe-kv").replaceChildren();
    const r = await fetch("/api/ripestat/" + encodeURIComponent(cp.ip));
    if (currentProfile !== cp) return null;
    if (!r.ok) { $("ripe-note").textContent = await r.text(); return null; }
    const d = await r.json();
    const days = d.first_seen ? Math.round((Date.now() - Date.parse(d.first_seen + (d.first_seen.endsWith("Z") ? "" : "Z"))) / 86400000) : null;
    fillKv($("ripe-kv"), [
      ["prefix", d.prefix || "not announced"],
      ["origin", d.asn ? `AS${d.asn} ${d.holder || ""}`.trim() + (d.origins > 1 ? ` (+${d.origins - 1} more origins)` : "") : ""],
      ["announced since", d.first_seen ? `${d.first_seen.slice(0, 10)} (${days} days)` : ""],
      ["seen by", d.visibility !== undefined ? `${d.visibility}% of RIPE RIS peers` : ""],
      ["RPKI", d.rpki || ""],
      ["block", d.block || ""],
      ["abuse contact", d.abuse.join(", ") || ((d.missing || []).some((m) => m.includes("abuse")) ? "RIPEstat did not answer, try again later" : "none published")],
    ]);
    const notes = [];
    if ((d.missing || []).length) notes.push(`Part of the answer is missing (${d.missing.join("; ")}): it is asked again next time.`);
    if (!d.announced) notes.push("The address is not announced on the Internet right now: packets claiming to come from it are probably forged, or the space was withdrawn.");
    if (days !== null && days < 30) notes.push(`The prefix appeared only ${days} days ago: fresh address space is often used for short campaigns, and sometimes hijacked.`);
    if (d.rpki === "invalid" || d.rpki === "invalid_asn" || d.rpki === "invalid_length") notes.push("RPKI invalid: the announcing network is not authorised for this prefix. A misconfiguration, or a hijack.");
    if (d.origins > 1) notes.push("More than one network announces it (MOAS): anycast, a migration, or a hijack.");
    notes.push("Source: RIPEstat by RIPE NCC" + (d.cached ? " (cached)" : "") + ".");
    $("ripe-note").textContent = notes.join(" ");
    return d;
  }

  function abuseReport(cp, contacts) {
    const { ip, p, records, last } = cp;
    const fmt = (t) => new Date(t * 1000).toISOString().replace("T", " ").slice(0, 19);
    const ports = (p.ports || []).slice(0, 12).map(([port, n]) => `${port} (${n})`).join(", ");
    const lines = [
      "Hello,",
      "",
      `The address ${ip}${cp.asn ? ` (AS${cp.asn} ${cp.org || ""})`.replace(" )", ")") : ""} has been sending unsolicited traffic to a monitoring sensor I operate.`,
      "",
      `Period (UTC): ${fmt(records[0] ? records[0].t : last.t)} to ${fmt(last.t)}`,
      `Records: ${records.length}${ports ? `; destination ports: ${ports}` : ""}`,
    ];
    const ex = [...new Set(records.flatMap((r) => r.ex || []))];
    if (ex.length) {
      lines.push(`Known exploit attempts: ${ex.map((id) => {
        const x = state.exploits[id];
        return x ? `${x.name}${x.cves.length ? " (" + x.cves.map((c) => c.id).join(", ") + ")" : ""}` : id;
      }).join("; ")}`);
    }
    const creds = p.credentials || [];
    if (creds.length) lines.push(`Login attempts: ${creds.length} user name and password pairs, for example ${creds.slice(0, 3).map(([u, pw]) => credLabel(u, pw)).join(", ")}`);
    const hosts = [...new Set(records.flatMap((r) => (r.ix && r.ix.hosts) || []))];
    if (hosts.length) lines.push(`The payloads try to download and run programs from: ${hosts.slice(0, 5).join(", ")}`);
    lines.push("", "Sample records (UTC time, destination port, kind, what was seen):");
    for (const r of records.slice(-10)) lines.push(`- ${fmt(r.t)} · ${r.dp ?? "-"} · ${r.k} · ${(r.x || "").slice(0, 120)}`);
    lines.push("", "This looks like a compromised or abused host. Could you look into it?", "", "Thank you.");
    $("abuse-to").value = contacts.join(", ");
    $("abuse-subject").value = `Unsolicited traffic and attack attempts from ${ip}`;
    $("abuse-body").value = lines.join("\n");
    $("abuse-note").textContent = (contacts.length ? "Contact from RIPEstat. " : "No abuse contact found: check the network's registry entry. ")
      + "Read and edit before sending; add your sensor's address if their process needs it. Nothing is sent from here.";
    updateMailLink();
    if (!$("abuse").open) $("abuse").showModal();
  }

  function updateMailLink() {
    $("abuse-mail").href = `mailto:${encodeURIComponent($("abuse-to").value)}?subject=${encodeURIComponent($("abuse-subject").value)}&body=${encodeURIComponent($("abuse-body").value)}`;
  }

  function openDetail(e) {
    detailEvent = e;
    fillKv($("detail-kv"), [
      ["Time", new Date(e._t).toString()],
      ["Antenna", `${e.a} #${e.seq}`],
      ["Kind", e.k],
      ["Destination", eventPorts(e).join(", ") + (e.p ? ` (${e.p})` : "")],
      ["Source port", e.sp],
      ["The port", { open: "open: the sensor answers there", tarpit: "open: a tarpit", closed: "closed: nothing of the sensor listens there" }[e.d && e.d.port_state] || ""],
      ["Truncated", e.d && e.d.truncated ? "yes: the sender sent more than the antenna kept" : ""],
      ["Stands for", e.rl ? `${e.rl.n.toLocaleString()} records alike, until ${new Date(e.rl.last * 1000).toLocaleString([], { hour12: false })}: the history keeps the first ones in full and one row an hour for the rest` : ""],
      ["Logins in them", e.rl && e.rl.cr.length ? e.rl.cr.slice(0, 40).map(([service, u, pw, n]) => `${credLabel(u, pw, service)}${n > 1 ? " ×" + n : ""}`).join(", ") + (e.rl.cr.length > 40 || e.rl.more ? " …" : "") : ""],
    ]);
    $("detail-json").textContent = JSON.stringify(e.d, null, 2);
    $("detail-record").hidden = false;
    const why = whySentence(e);
    $("detail-why").textContent = why ? `${"●".repeat(e.iv || 0)} ${whyIcons(e)} ${why}` : "Nothing in this record stands out by itself.";
    $("detail-why").className = "why-line" + (e.iv >= 2 ? " hot" : "");
    openProfile(e.ip, e);
  }

  /* ----------------------------------------------------------- profile tabs */

  let profileTab = "overview";
  function showProfileTab(name) {
    profileTab = name;
    for (const b of document.querySelectorAll(".ptabs [data-ptab]")) {
      b.setAttribute("aria-selected", String(b.dataset.ptab === name));
    }
    for (const div of document.querySelectorAll("#detail .ptab")) div.hidden = div.id !== "ptab-" + name;
    if (name === "relations" && currentProfile && detailEvent && currentProfile.ip === detailEvent.ip) loadRelations(currentProfile.ip);
    if (name === "prompt") fillPrompt();
    if (name === "activity" && currentProfile) {
      // The canvas had no width while its tab was hidden.
      const p = currentProfile.p || {};
      drawTimeline($("profile-timeline"), currentProfile.records, p.first, p.last);
    }
  }
  for (const b of document.querySelectorAll(".ptabs [data-ptab]")) {
    b.addEventListener("click", () => showProfileTab(b.dataset.ptab));
  }

  /* -------------------------------------------------------------- AI prompt */

  const PROMPT_GOALS = {
    explain: "Explain what this record shows: the protocol and what the client tried to do, the tool or bot family it most likely comes from, and whether it is ordinary Internet background noise or something targeted. Say which fields support each conclusion.",
    actor: "Assess the source from all its records: what kind of actor it is (research scanner, botnet node, brute forcer, exploit kit, human operator), what it is after, how it behaves over time, and how much attention it deserves. Separate what the data shows from what you infer.",
    defend: "Say what a defender exposed to the same traffic should do: which services or versions are at risk, configuration hardening, and detection rules (Suricata/Snort, Sigma, or firewall rules) matching what the source did. Keep the rules specific to the evidence.",
    iocs: "List indicators worth sharing (addresses, URLs, hashes, user agents, credentials lists, fingerprints) with a confidence for each and the reason, and point out which ones are shared infrastructure that should not be blocked blindly.",
  };

  // Compact copies of records: the fields that carry meaning, none of the console's bookkeeping.
  function promptRecord(r, opts) {
    const out = { time: new Date((r.t || r._t / 1000) * 1000).toISOString(), kind: r.k,
      destination_ports: eventPorts(r), source_port: r.sp };
    if (!opts.hideAntenna && r.a) out.antenna = r.a;
    if (r.p) out.transport = r.p;
    if (r.x) out.summary = r.x;
    if (r.d && Object.keys(r.d).length) {
      const d = { ...r.d };
      if (!opts.passwords) {
        if (d.logdata) d.logdata = Object.fromEntries(Object.entries(d.logdata).map(([k, v]) => [k, /pass/i.test(k) ? "(hidden)" : v]));
        if (d.logins) d.logins = d.logins.map(([u]) => [u, "(hidden)"]);
      }
      out.detail = d;
    }
    if (r.cr) out.logins = opts.passwords ? r.cr : r.cr.map(([s, u]) => [s, u, "(hidden)"]);
    if (r.ex) out.known_exploits = r.ex.map((id) => {
      const x = state.exploits[id];
      return x ? { id, name: exploitName(id), cves: x.cves.map((c) => c.id + (c.kev ? " (CISA KEV)" : "")) } : { id, name: exploitName(id) };
    });
    if (r.ix) out.indicators_in_payload = r.ix;
    if (r.fm) out.families = r.fm;
    if (r.tg) out.tags = r.tg;
    if (r.i) out.ioc_lists = r.i;
    if (r.rs) out.research_scanner = r.rs;
    if (r.ci) out.client = r.ci;
    if (r.mw) out.misp_warninglists = r.mw;
    if (r.ml) out.malware = r.ml;
    if (r.rl) out.stands_for = { note: "One stored row for many records alike, still growing within its hour. The detail shown is the first of them; the logins listed here are from all of them.", records: r.rl.n, first: new Date(r.rl.first * 1000).toISOString(), last: new Date(r.rl.last * 1000).toISOString(),
      logins: r.rl.cr.slice(0, 40).map(([s, u, pw, n]) => (opts.passwords ? [s, u, pw, n] : [s, u, "(hidden)", n])) };
    if (r.ac) out.tracked_actor = r.ac[1];
    if (r.bs) out[r.bs.type === "reflection" || r.bs.type === "spoofed" ? "backscatter" : "probe"] = r.bs;
    if (r.att) out.attack_techniques = r.att;
    if (r.iv) out.interest_level = r.iv;
    if (r.dx) out.decoded = { protocol: r.dx.protocol, ...Object.fromEntries(r.dx.fields) };
    const why = whySentence(r);
    if (why) out.why_interesting = why;
    return out;
  }

  function buildPrompt() {
    const e = detailEvent || {};
    const cp = currentProfile && currentProfile.ip === e.ip ? currentProfile : null;
    const opts = { passwords: $("prompt-passwords").checked, hideAntenna: $("prompt-antenna").checked };
    const goal = $("prompt-goal").value;
    const lang = $("prompt-lang").value;
    const p = (cp && cp.p) || {};
    const g = (cp && cp.last && cp.last.g) || e.g || {};
    const source = {
      address: e.ip,
      network: { asn: (cp && cp.asn) || g.asn || null, organisation: (cp && cp.org) || g.org || null, country: g.country || g.cc || null, city: g.city || null },
    };
    for (const [k, v] of Object.entries({
      first_seen: p.first ? new Date(p.first * 1000).toISOString() : null,
      last_seen: p.last ? new Date(p.last * 1000).toISOString() : null,
      records: p.n, connections: p.connections, verdict: p.verdict, ioc_lists: p.listed, ioc_score: p.score,
      research_scanner: p.research, ports: (p.ports || []).slice(0, 30), services: p.services, connections_that_sent_nothing: p.silent || undefined,
      tags: (p.tags || []).map((t) => (t.about ? `${t.tag} (${t.about})` : t.tag || t)), rhythm: p.rhythm, 
      // Two stacks, two habits: the SYNs a scanner writes itself, and the connections its system opens.
      source_ports_hand_made_syns: p.source_ports && p.source_ports.text, source_ports_system_connections: p.source_ports_kernel && p.source_ports_kernel.text,
      launched_together_with: p.started_with,
      network_registered_in: p.asn_country,
      campaign: cp && cp.campaign ? { same_dropper: cp.campaign.label, sources: cp.campaign.sources,
        servers_over_time: cp.campaign.servers.map((s) => ({ host: s.host, ports: s.ports, markers: s.markers, first: new Date(s.first * 1000).toISOString(), last: new Date(s.last * 1000).toISOString(), sources: s.members })) } : null,
      login_phases: p.login_phases ? { ...p.login_phases, login: opts.passwords ? p.login_phases.login : p.login_phases.login[0], meaning: "reused: sessions that came straight in with a login that had already worked for this source" } : null,
      ttl_of_its_connections: p.ttl_mix,
      wait_before_first_byte: p.first_byte && p.first_byte.median_s >= 1 ? p.first_byte : null,
      ioc_score_note: !p.score && cp && cp.last && cp.last.sl ? `named by ${cp.last.sl} lists, not scored: a declared scanner that only scans` : null,
      sweep: p.sweep, tarpit_seconds: p.tarpit_s,
      mitre_attack: (p.attack || []).map((t) => `${t.id} ${t.name} (${t.tactic})`),
      patterns: (p.patterns || []).filter((x) => !x.common && (opts.passwords || (x.kind !== "cred" && x.kind !== "wordlist"))).map((x) => `${patternTitle(x)} (${x.n ? `this source ${x.n} time${x.n > 1 ? "s" : ""}, ` : ""}${x.sources} source${x.sources > 1 ? "s" : ""} in all)`),
      credentials_tried: p.credentials ? p.credentials.slice(0, 40).map(([u, pw, n]) => (opts.passwords ? [u, pw, n] : [u, n])) : undefined,
      other_sources_in_same_network: p.same_network,
    })) if (v !== undefined && v !== null && !(Array.isArray(v) && !v.length)) source[k] = v;
    const out = {
      task: PROMPT_GOALS[goal] + (lang ? ` Answer in ${lang}.` : ""),
      context: "These records come from an Internet-facing sensor that exposes no real service: a tarpit, decoy services (OpenCanary), a listener that keeps the first bytes clients send, and a make-believe BusyBox shell. Every connection to it is unsolicited. Logins are what scanners tried against the decoys, not anyone's real credentials. The sensor never fetched anything the clients named, so URLs and hosts in payloads were not visited. The replies of the shell are made up, including the size and progress of downloads. login_policy third lets in the listed factory passwords, and anything on the third try of one connection. Time is UTC.",
      guidance: "Base the answer on these fields; say plainly when they are not enough to conclude something, and do not invent indicators that are not in the data.",
    };
    if (e.k) out.record_clicked = promptRecord(e, opts);
    out.source = source;
    if ($("prompt-records").checked && cp && cp.records) {
      out.recent_records = cp.records.filter((r) => r.id !== e.id).slice(-25).map((r) => promptRecord(r, opts));
    }
    return JSON.stringify(out, null, 2);
  }

  function fillPrompt() {
    const text = buildPrompt();
    $("prompt-body").value = text;
    $("prompt-size").textContent = `${text.length.toLocaleString()} characters, about ${Math.ceil(text.length / 4).toLocaleString()} tokens`;
    $("prompt-copy").textContent = "Copy";
  }
  for (const id of ["prompt-goal", "prompt-records", "prompt-passwords", "prompt-antenna", "prompt-lang"]) {
    $(id).addEventListener("change", fillPrompt);
  }
  $("prompt-copy").addEventListener("click", async () => {
    const body = $("prompt-body");
    try {
      // The clipboard API needs HTTPS; on plain http the old way still works.
      if (window.isSecureContext && navigator.clipboard) await navigator.clipboard.writeText(body.value);
      else { body.select(); if (!document.execCommand("copy")) throw new Error("copy refused"); }
      $("prompt-copy").textContent = "Copied";
    } catch (err) {
      body.select();
      $("prompt-copy").textContent = "Press Ctrl+C";
    }
  });

  function setTabCount(id, n) {
    $(id).textContent = n ? String(n) : "";
  }

  // Bot families and techniques: names from the profile's tags, evidence from the records.
  function renderFamilies(p, records) {
    const evidence = new Map();
    for (const r of records) for (const [tag, ev] of r.fm || []) if (!evidence.has(tag)) evidence.set(tag, ev);
    const tags = (p.tags || []).filter((t) => t.family === "family" || t.family === "technique");
    $("profile-families-box").hidden = !tags.length;
    $("profile-families").replaceChildren(...tags.map((t) => {
      const item = document.createElement("li");
      item.className = t.family;
      const name = Object.assign(document.createElement("b"), { textContent: t.name });
      const kind = Object.assign(document.createElement("span"), { className: "dim", textContent: t.family === "family" ? "" : " · technique" });
      const about = Object.assign(document.createElement("p"), { textContent: t.about });
      item.append(name, kind, about);
      const ev = evidence.get(t.tag);
      if (ev) item.append(Object.assign(document.createElement("code"), { textContent: ev }));
      return item;
    }));
  }

  const relationsLoaded = new Set();
  async function loadRelations(ip) {
    if (relationsLoaded.has(ip)) return;
    relationsLoaded.add(ip);
    const list = $("profile-similar"), note = $("profile-similar-note");
    list.replaceChildren();
    note.textContent = "Looking for similar sources…";
    try {
      const r = await fetch("/api/similar/" + encodeURIComponent(ip));
      const found = r.ok ? await r.json() : [];
      if (detailEvent.ip !== ip) return;
      note.textContent = found.length ? "By ports, patterns, tags, TCP fingerprint and network, in the last hours." : "No source close enough in the last hours.";
      list.replaceChildren(...found.map((s) => {
        const item = li(`${s.ip}${s.cc ? " · " + s.cc : ""}${s.org ? " · " + s.org : ""}`, `${Math.round(s.score * 100)}%`, () => openProfile(s.ip), s.listed && s.listed.length ? "listed" : s.research ? "research" : "");
        item.title = s.why.join(", ");
        item.firstChild.append(Object.assign(document.createElement("span"), { className: "why-small", textContent: s.why.join(" · ") }));
        return item;
      }));
    } catch (err) { note.textContent = "Could not load similar sources."; }
    try {
      const r = await fetch("/api/infrastructure/" + encodeURIComponent(ip));
      if (!r.ok || detailEvent.ip !== ip) return;
      drawInfra($("infra"), await r.json());
    } catch (err) { /* the note stays */ }
  }

  // A small force layout, run to the end before drawing: tens of nodes, no library needed.
  function drawInfra(svg, g) {
    const NS = "http://www.w3.org/2000/svg";
    svg.replaceChildren();
    const hubs = g.nodes.filter((n) => n.type !== "source");
    if (!hubs.length) {
      svg.setAttribute("height", "40");
      const t = document.createElementNS(NS, "text");
      t.setAttribute("x", "8"); t.setAttribute("y", "24"); t.setAttribute("class", "infra-empty");
      t.textContent = "It names no download server or script that another source shares.";
      svg.append(t);
      return;
    }
    const W = Math.max(600, svg.clientWidth || 900), H = 420;
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.setAttribute("height", String(H));
    const index = new Map(g.nodes.map((n, i) => [n.id, i]));
    const pos = g.nodes.map((n, i) => {
      const a = (i / g.nodes.length) * Math.PI * 2;
      const r = n.id === g.root ? 0 : n.type === "source" ? 170 : 90;
      return { x: W / 2 + Math.cos(a) * r, y: H / 2 + Math.sin(a) * r * 0.8, vx: 0, vy: 0 };
    });
    const links = g.edges.map(([a, b]) => [index.get(a), index.get(b)]).filter(([a, b]) => a !== undefined && b !== undefined);
    for (let step = 0; step < 300; step++) {
      const k = 1 - step / 300;
      for (let i = 0; i < pos.length; i++) {
        for (let j = i + 1; j < pos.length; j++) {
          const dx = pos[i].x - pos[j].x, dy = pos[i].y - pos[j].y;
          const d2 = Math.max(dx * dx + dy * dy, 25);
          const f = 5000 / d2;
          pos[i].vx += dx * f / Math.sqrt(d2); pos[i].vy += dy * f / Math.sqrt(d2);
          pos[j].vx -= dx * f / Math.sqrt(d2); pos[j].vy -= dy * f / Math.sqrt(d2);
        }
      }
      for (const [a, b] of links) {
        const dx = pos[b].x - pos[a].x, dy = pos[b].y - pos[a].y;
        const d = Math.sqrt(dx * dx + dy * dy) || 1;
        const f = (d - 120) * 0.02;
        pos[a].vx += dx / d * f; pos[a].vy += dy / d * f;
        pos[b].vx -= dx / d * f; pos[b].vy -= dy / d * f;
      }
      for (const p of pos) {
        p.vx += (W / 2 - p.x) * 0.002; p.vy += (H / 2 - p.y) * 0.002;
        p.x = Math.min(W - 20, Math.max(20, p.x + p.vx * k)); p.y = Math.min(H - 16, Math.max(16, p.y + p.vy * k));
        p.vx *= 0.6; p.vy *= 0.6;
      }
    }
    for (const [a, b] of links) {
      const l = document.createElementNS(NS, "line");
      l.setAttribute("x1", pos[a].x); l.setAttribute("y1", pos[a].y);
      l.setAttribute("x2", pos[b].x); l.setAttribute("y2", pos[b].y);
      l.setAttribute("class", "infra-edge");
      svg.append(l);
    }
    g.nodes.forEach((n, i) => {
      const p = pos[i];
      const grp = document.createElementNS(NS, "g");
      grp.setAttribute("transform", `translate(${p.x},${p.y})`);
      const title = document.createElementNS(NS, "title");
      let shape;
      if (n.type === "source") {
        shape = document.createElementNS(NS, "circle");
        shape.setAttribute("r", n.id === g.root ? "9" : "5");
        shape.setAttribute("class", "infra-src " + (n.listed && n.listed.length ? "listed" : n.research ? "research" : "unlisted") + (n.id === g.root ? " root" : ""));
        title.textContent = `${n.ip}${n.cc ? " · " + n.cc : ""}${n.org ? " · " + n.org : ""} · ${n.n} records`;
        if (n.ip !== g.root) pressable(grp, () => openProfile(n.ip));
      } else {
        shape = document.createElementNS(NS, "rect");
        shape.setAttribute("x", "-7"); shape.setAttribute("y", "-7");
        shape.setAttribute("width", "14"); shape.setAttribute("height", "14");
        if (n.type === "commands") shape.setAttribute("transform", "rotate(45)");
        shape.setAttribute("class", "infra-hub " + n.type);
        title.textContent = `${n.type === "host" ? "Download server" : "Command script"}: ${n.label} · ${n.sources} sources`;
        const label = document.createElementNS(NS, "text");
        label.setAttribute("x", "11"); label.setAttribute("y", "4");
        label.textContent = n.label.length > 34 ? n.label.slice(0, 33) + "…" : n.label;
        grp.append(label);
        pressable(grp, () => showPattern(n.type, n.id));
      }
      grp.setAttribute("class", "infra-node");
      grp.prepend(shape);
      grp.append(title);
      svg.append(grp);
    });
    $("infra-note").textContent = `${hubs.length} server${hubs.length > 1 ? "s or scripts" : " or script"} and ${g.nodes.length - hubs.length} sources${g.truncated ? " (cut at 80 nodes)" : ""}. Squares are download servers, diamonds command scripts; click to open. Nothing is contacted.`;
  }

  // Replays a shell session in a little terminal, with the real pauses (capped) when the
  // antenna kept them.
  function replaySession(d, box) {
    if (box._timer) { clearTimeout(box._timer); box._timer = null; }
    const pre = box.querySelector("pre.term") || box.appendChild(Object.assign(document.createElement("pre"), { className: "term" }));
    pre.textContent = "";
    const speed = +(box.querySelector("select.speed") || { value: 1 }).value;
    const steps = [];
    for (const [u, pw] of d.logins || []) steps.push({ at: null, text: `login: ${u}\nPassword: ${pw}\n` });
    steps.push({ at: null, text: d.logged_in ? "\nBusyBox built-in shell (ash)\n" : "Login incorrect\n" });
    const times = d.times_ms || [];
    (d.commands || []).forEach((c, i) => {
      steps.push({ at: times[i] ?? null, text: `# ${c}\n` });
      const reply = (d.replies || [])[i];
      if (reply) steps.push({ at: -1, text: reply.replace(/\r/g, "") });
    });
    steps.push({ at: null, text: `\n[session ${d.ended || "ended"}]` });
    let i = 0, prev = 0;
    const next = () => {
      if (i >= steps.length || !pre.isConnected) return;
      const s = steps[i++];
      pre.textContent += s.text;
      pre.scrollTop = pre.scrollHeight;
      if (i >= steps.length) return;
      const n = steps[i];
      let wait = 500;
      if (n.at === -1) wait = 60;
      else if (n.at !== null) { wait = Math.min(4000, Math.max(80, n.at - prev)); prev = n.at; }
      box._timer = setTimeout(next, wait / speed);
    };
    next();
  }

  function badge(text, cls) {
    const b = document.createElement("span");
    b.className = "pill " + (cls || "");
    b.textContent = text;
    return b;
  }

  function duration(s) {
    if (s < 1) return `${Math.round(s * 1000)} ms`;
    if (s < 90) return `${s.toFixed(s < 10 ? 1 : 0)} s`;
    if (s < 5400) return `${Math.round(s / 60)} min`;
    if (s < 172800) return `${(s / 3600).toFixed(1)} h`;
    return `${Math.round(s / 86400)} days`;
  }

  // Rows that open something: reachable with Tab and opened with Enter or Space, like a button.
  function pressable(item, onPress) {
    item.addEventListener("click", onPress);
    item.tabIndex = 0;
    item.dataset.press = "1";
    return item;
  }
  document.addEventListener("keydown", (ev) => {
    const t = ev.target;
    if ((ev.key === "Enter" || ev.key === " ") && t.dataset && t.dataset.press) {
      ev.preventDefault();
      t.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    }
  });

  function li(label, n, onClick, cls) {
    const item = document.createElement("li");
    const a = document.createElement("span");
    a.textContent = label;
    const b = document.createElement("span");
    b.className = "n";
    b.textContent = n;
    item.append(a, b);
    if (cls) item.classList.add(cls);
    if (onClick) pressable(item, onClick);
    return item;
  }

  function drawTimeline(canvas, records, first, last) {
    canvas.width = Math.max(200, canvas.clientWidth);
    const ctx = canvas.getContext("2d");
    const w = canvas.width, h = canvas.height;
    ctx.fillStyle = "#14181c";
    ctx.fillRect(0, 0, w, h);
    if (!records.length) return;
    const t0 = Math.min(first || records[0].t, records[0].t) * 1000;
    const t1 = Math.max(Date.now(), (last || 0) * 1000);
    const bins = Math.min(w, 240);
    const counts = new Float32Array(bins), listed = new Float32Array(bins), data = new Float32Array(bins);
    for (const r of records) {
      const i = Math.min(bins - 1, Math.floor((r.t * 1000 - t0) / (t1 - t0 + 1) * bins));
      counts[i]++;
      if (r.k === "payload" || r.k === "decoy" || r.k === "session") data[i]++;
      if (r.i) listed[i]++;
    }
    let max = 1;
    for (const v of counts) max = Math.max(max, v);
    const bw = w / bins;
    for (let i = 0; i < bins; i++) {
      if (!counts[i]) continue;
      const bh = Math.max(2, Math.log2(1 + counts[i]) / Math.log2(1 + max) * (h - 14));
      ctx.fillStyle = listed[i] ? COLORS.listed : COLORS.unlisted;
      ctx.fillRect(i * bw, h - 12 - bh, Math.max(1, bw - 1), bh);
      if (data[i]) { ctx.fillStyle = "#c7d2dc"; ctx.fillRect(i * bw, h - 12 - bh, Math.max(1, bw - 1), 2); }
    }
    ctx.fillStyle = COLORS.text;
    ctx.font = "10px ui-monospace, monospace";
    ctx.fillText(new Date(t0).toLocaleString([], { hour12: false }), 2, h - 2);
    const end = "now";
    ctx.fillText(end, w - ctx.measureText(end).width - 2, h - 2);
  }

  function drawDays(box, days, since, onDay) {
    box.replaceChildren();
    if (!days.length) return;
    const end = Math.floor(Date.now() / 86400000);
    const start = Math.max(Math.floor(since / 86400), end - 59);
    const byDay = new Map(days.map((d) => [Math.floor(d.day / 86400), d]));
    let max = 1;
    for (const d of days) max = Math.max(max, d.n !== undefined ? d.n : d.sources);
    for (let day = start; day <= end; day++) {
      const d = byDay.get(day);
      const cell = document.createElement("span");
      cell.className = "day" + (d ? (d.listed && d.listed.length ? " listed" : " on") : "");
      const v = d ? (d.n !== undefined ? d.n : d.sources) : 0;
      if (d) cell.style.setProperty("--h", Math.max(15, Math.log2(1 + v) / Math.log2(1 + max) * 100) + "%");
      const date = new Date(day * 86400000).toLocaleDateString([], { day: "numeric", month: "short" });
      cell.title = d ? `${date}: ${v.toLocaleString()} ${d.n !== undefined ? "records" : "sources"}` +
        (d.ports ? ` · ports ${d.ports.map((p) => p[0]).join(", ")}` : "") : `${date}: not seen`;
      if (d && onDay) cell.addEventListener("click", () => onDay(d));
      box.append(cell);
    }
  }

  function noteForm(target) {
    const n = state.notes[target] || { label: "", note: "" };
    $("profile-label").value = n.label;
    $("profile-text").value = n.note;
    $("profile-note-state").textContent = n.updated ? `last saved ${new Date(n.updated * 1000).toLocaleString([], { hour12: false })}` : "";
    $("profile-note").dataset.target = target;
    $("ptab-n-notes").textContent = n.label || n.note ? "●" : "";
  }

  $("pin-source").addEventListener("click", () => {
    state.pinnedSource = detailEvent.ip;
    $("pin-source").textContent = "Pinned";
    $("compare-source").hidden = true;
  });
  $("compare-source").addEventListener("click", () => compareSources(state.pinnedSource, detailEvent.ip));
  $("open-asn").addEventListener("click", () => openNetwork({ asn: $("open-asn").dataset.asn }));
  $("open-ripe").addEventListener("click", loadRipe);
  $("open-abuse").addEventListener("click", async () => {
    const cp = currentProfile;
    if (!cp) return;
    const d = state.status && state.status.ripestat ? await loadRipe() : null;
    abuseReport(cp, (d && d.abuse) || []);
  });
  for (const id of ["abuse-to", "abuse-subject", "abuse-body"]) $(id).addEventListener("input", updateMailLink);
  $("abuse-copy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($("abuse-body").value); $("abuse-copy").textContent = "Copied"; } catch (err) { $("abuse-body").select(); }
    setTimeout(() => { $("abuse-copy").textContent = "Copy"; }, 1500);
  });
  $("open-net24").addEventListener("click", () => {
    const ip = detailEvent.ip;
    const net = ip.includes(":") ? ip.split(":").slice(0, 3).join(":") + "::/48" : ip.split(".").slice(0, 3).join(".") + ".0/24";
    openNetwork({ net });
  });

  $("profile-note").addEventListener("submit", (ev) => {
    ev.preventDefault();
    saveNote(ev.target.dataset.target, $("profile-label").value.trim(), $("profile-text").value, $("profile-note-state"));
  });

  async function openProfile(ip, clicked) {
    if (!clicked) {
      detailEvent = { ip };
      $("detail-record").hidden = true;
    }
    noteForm("ip:" + ip);
    relationsLoaded.delete(ip);
    $("profile-similar").replaceChildren();
    $("infra").replaceChildren();
    $("profile-families-box").hidden = true;
    showProfileTab("overview");
    $("profile-days-box").hidden = true;
    const pinned = state.pinnedSource;
    $("pin-source").textContent = pinned === ip ? "Pinned" : "Pin to compare";
    $("compare-source").hidden = !pinned || pinned === ip;
    $("compare-source").textContent = pinned ? `Compare with ${pinned}` : "";
    $("open-asn").hidden = true;
    $("detail-title").textContent = ip;
    const badges = $("profile-badges");
    badges.replaceChildren(badge("loading…", "dim"));
    for (const id of ["profile-activity", "profile-ports", "profile-payloads", "profile-patterns",
                      "profile-neighbours", "profile-records"]) $(id).replaceChildren();
    const box = $("detail-lookup");
    box.hidden = !(state.status && state.status.lookups);
    if (!box.hidden) lookup(ip);
    if (!$("detail").open) $("detail").showModal();

    let data;
    try {
      const r = await fetch("/api/source/" + encodeURIComponent(ip));
      if (!r.ok) { badges.replaceChildren(badge(await r.text(), "dim")); return; }
      data = await r.json();
    } catch (err) { badges.replaceChildren(badge("could not load the profile", "dim")); return; }
    if (detailEvent.ip !== ip) return;
    const p = data.profile || {};
    // By the time things happened: a decoy's log is read a moment after a SYN is seen.
    const records = (data.records || []).sort((a, b) => a.t - b.t || a.id - b.id);
    const last = records[records.length - 1] || clicked || {};
    const hist = data.history;
    detailHistory = hist;
    if (hist && hist.days.length) {
      $("profile-days-box").hidden = false;
      drawDays($("profile-days"), hist.days, hist.since, null);
      const since = new Date(hist.since * 1000).toLocaleDateString();
      $("profile-days-note").textContent = `Seen on ${hist.active_days} day${hist.active_days > 1 ? "s" : ""} since ${since}` +
        `, ${hist.records.toLocaleString()} records; first ever ${new Date(hist.first * 1000).toLocaleString([], { hour12: false })}.`;
    }
    if (state.status && state.status.rdns) {
      fetch("/api/rdns/" + encodeURIComponent(ip)).then((r) => r.ok ? r.json() : null).then((d) => {
        if (!d || detailEvent.ip !== ip) return;
        const b = badge(d.name ? `${d.name}${d.confirmed ? " ✓" : " (not confirmed)"}` : "no reverse DNS", d.name ? "" : "dim");
        b.title = d.name ? (d.confirmed ? "PTR name, which resolves back to this address" : "PTR name, which does not resolve back to this address: anyone can set it") : "";
        $("profile-badges").prepend(b);
      }).catch(() => {});
    }

    badges.replaceChildren();
    const g = last.g || {};
    const place = [g.city, g.country || p.country].filter(Boolean).join(", ");
    if (place) badges.append(badge(place));
    if (g.asn || p.asn) {
      badges.append(badge(`AS${g.asn || p.asn} ${g.org || p.org || ""}`.trim()));
      $("open-asn").hidden = false;
      $("open-asn").dataset.asn = g.asn || p.asn;
    }
    const feeds = (p.listed && p.listed.length) ? p.listed : (last.i || []);
    if (feeds.length) badges.append(badge("listed: " + feeds.join(", "), "listed"));
    else badges.append(badge("not in IoC lists", "unlisted"));
    if (p.score || last.sc) badges.append(badge(`IoC score ${p.score || last.sc}`));
    else if (last.sl) badges.append(Object.assign(badge(`on ${last.sl} lists, not scored`), { title: "A declared scanner that only scans: lists name it for the volume, so it gets no IoC score" }));
    if (p.research || last.rs) badges.append(badge(`research scanner: ${p.research || last.rs}`, "research"));
    currentProfile = { ip, p, records, last, campaign: data.campaign, asn: g.asn || p.asn, org: g.org || p.org };
    $("ripe-box").hidden = true;
    $("open-ripe").hidden = !(state.status && state.status.ripestat);
    const topPorts = (p.ports || []).slice(0, 3).map(([port]) => port);
    extLinks($("profile-links"), [
      ["AbuseIPDB", `https://www.abuseipdb.com/check/${ip}`],
      ["GreyNoise", `https://viz.greynoise.io/ip/${ip}`],
      ["Shodan", `https://www.shodan.io/host/${ip}`],
      ["Censys", `https://search.censys.io/hosts/${ip}`],
      ["VirusTotal", `https://www.virustotal.com/gui/ip-address/${ip}`],
      ["OTX", `https://otx.alienvault.com/indicator/ip/${ip}`],
      ["ThreatFox", `https://threatfox.abuse.ch/browse.php?search=ioc%3A${ip}`],
      ["RIPEstat", `https://stat.ripe.net/${ip}`],
      ...(g.asn || p.asn ? [["bgp.tools", `https://bgp.tools/as/${g.asn || p.asn}`]] : []),
      ...topPorts.map((port) => [`ISC port ${port}`, `https://isc.sans.edu/port.html?port=${port}`]),
    ]);
    if (p.verdict) {
      const vb = badge(`verdict: ${p.verdict}`, "verdict " + p.verdict);
      vb.title = verdictText[p.verdict] || "";
      badges.prepend(vb);
    }
    $("profile-tags").replaceChildren(...((p.tags || []).length ? [tagChips(p.tags)] : []));
    $("profile-attack-box").hidden = !(p.attack || []).length;
    $("profile-attack").replaceChildren(...(p.attack || []).map((t) => Object.assign(document.createElement("a"), {
      className: "chip attack", href: t.url, target: "_blank", rel: "noopener noreferrer",
      textContent: `${t.id} ${t.name}`, title: `${t.tactic} · opens attack.mitre.org`,
    })));
    const cloud = [...records].reverse().find((r) => r.cl);
    if (cloud) badges.append(badge(cloud.cl, "cloud"));
    const acRec = [...records].reverse().find((r) => r.ac);
    if (acRec) {
      const b = badge(`actor: ${acRec.ac[1]}`, "listed");
      b.style.cursor = "pointer";
      b.title = "A tracked actor: open it";
      b.addEventListener("click", async () => {
        if (!trackedRows.length) { try { trackedRows = (await (await fetch("/api/tracked")).json()).rows; } catch (err) { /* ignore */ } }
        $("detail").close(); openTracked(acRec.ac[0]);
      });
      badges.prepend(b);
    }
    const wlRec = [...records].reverse().find((r) => r.mw);
    for (const [group, label] of Object.entries((wlRec && wlRec.mw) || {})) {
      if (group === "scanner") continue;  // shown as research scanner
      const b = badge(`${WL_NAMES[group] || group}: ${label}`, "cloud");
      b.title = WL_ABOUT[group] || "";
      badges.append(b);
    }
    if (records.some((r) => r.tor)) badges.append(badge("Tor exit", "tor"));
    explainSource(p, records, last, feeds, cloud ? cloud.cl : null);
    for (const a of p.antennas || []) {
      const b = badge(a);
      b.style.borderColor = antennaColor(a);
      badges.append(b);
    }

    drawTimeline($("profile-timeline"), records, p.first, p.last);
    const kinds = Object.entries(p.kinds || {}).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} ${v}`).join(" · ");
    const rh = p.rhythm;
    fillKv($("profile-activity"), [
      ["First seen", p.first ? new Date(p.first * 1000).toLocaleString([], { hour12: false }) : ""],
      ["Last seen", p.last ? new Date(p.last * 1000).toLocaleString([], { hour12: false }) : ""],
      ["Active for", p.first && p.last ? duration(p.last - p.first) : ""],
      ["Records", p.n !== undefined ? `${p.n.toLocaleString()} (${kinds})` : String(records.length)],
      ["Connections", p.connections ? `${p.connections.toLocaleString()} (completed connections: a tarpit's enter and exit count as one; SYNs and repeats are not connections)${p.silent ? `; ${p.silent.toLocaleString()} of them sent nothing, so they count for no service` : ""}` : ""],
      ["Client says", (p.clients || []).map(([k, n]) => `${k}${n > 1 ? " ×" + n : ""}`).join("\n")],
      ["Rhythm", rh ? `${rh.kind}, about every ${duration(rh.median_s)}` : ""],
      ["Port order", p.sweep || ""],
      ["Held in tarpits", p.tarpit_s ? duration(p.tarpit_s) : ""],
      ["Same network", p.same_network ? `${p.same_network} other sources in this AS` : ""],
      ["Network registered in", p.asn_country && p.cc && p.asn_country !== p.cc ? `${p.asn_country}, while the address is placed in ${p.cc}: normal for hosting companies, and a reason not to lean on the place` : ""],
      ["Registry check", p.rir_note ? `⚠ ${p.rir_note} — transferred space or a stale geo/ASN database` : ""],
      ["Source conflict", p.conflict === "research-vs-drop" ? "⚠ declared a research scanner, but its network is in Spamhaus DROP — reputation wins, verdict leans suspicious; blocking the whole network is safe" : ""],
    ]);

    const ports = p.ports || [];
    const pb = p.port_bands;
    const everyOnce = ports.length > 1 && ports.every(([, n]) => n === 1);
    $("profile-ports").replaceChildren();
    // When every port was hit once, the per-port list says nothing: lead with the spread.
    if (pb && (pb.distinct > 12 || everyOnce)) {
      $("profile-ports").append(li(`${pb.distinct} distinct ports`,
        `sys ${pb.system} · reg ${pb.registered} · dyn ${pb.dynamic}`));
    }
    $("profile-ports").append(...ports.slice(0, 24).map(([port, n]) =>
      li(String(port), n, () => setField("f-ports", port, false))));
    if (p.ports_other) $("profile-ports").append(li(`${p.ports_other} more on other ports`, ""));

    const samples = new Map();
    const raw = new Map();
    // Decoy records read better as a table, one row per kind of exchange. Fields that change on
    // every connection (a VNC challenge, a session id) are left out of the grouping, or a brute
    // force would give a thousand rows.
    const decoys = new Map();
    for (const r of records) {
      if (r.k !== "decoy") continue;
      const fields = Object.entries(r.d.logdata || {})
        .filter(([k]) => !DECOY_VOLATILE.test(k))
        .map(([k, v]) => [k.toLowerCase().replace(/_/g, " "), typeof v === "string" ? v : JSON.stringify(v)]);
      if (r.cr && r.cr[0] && r.cr[0][0] === "vnc") {
        // OpenCanary names only passwords from its short list; the console may have recovered
        // the others from the challenge and the response.
        const i = fields.findIndex(([k, v]) => k === "vnc password" && String(v).startsWith("<"));
        if (i >= 0) fields.splice(i, 1, r.cr[0][2] ? ["password (recovered)", r.cr[0][2]] : ["password", "not recovered"]);
      }
      const what = r.x || r.d.module || "decoy";
      const key = what + "\u0000" + JSON.stringify(fields);
      const row = decoys.get(key) || { what, port: eventPorts(r).join(","), fields, n: 0, last: 0 };
      row.n++;
      row.last = Math.max(row.last, r.t);
      decoys.set(key, row);
    }
    $("profile-decoys-box").hidden = !decoys.size;
    const dtable = $("profile-decoys");
    dtable.replaceChildren();
    for (const row of [...decoys.values()].sort((a, b) => b.n - a.n).slice(0, 60)) {
      const tr = document.createElement("tr");
      const fields = document.createElement("td");
      for (const [k, v] of row.fields) {
        fields.append(Object.assign(document.createElement("span"), { className: "fk", textContent: k + " " }),
          Object.assign(document.createElement("code"), { textContent: String(v).slice(0, 300) }), " ");
      }
      if (!row.fields.length) fields.append(Object.assign(document.createElement("span"), { className: "hint", textContent: "no details" }));
      tr.append(Object.assign(document.createElement("td"), { textContent: row.what }),
        Object.assign(document.createElement("td"), { textContent: row.port }),
        fields,
        Object.assign(document.createElement("td"), { className: "n", textContent: row.n > 1 ? `×${row.n}` : "" }));
      dtable.append(tr);
    }
    for (const r of records) {
      if (r.k !== "payload") continue;
      let text = r.x || "";
      if (r.d.text) text = r.d.text;
      const key = `${r.k} → ${eventPorts(r).join(",")}: ${text}`.slice(0, 400);
      samples.set(key, (samples.get(key) || 0) + 1);
      if (r.d && r.d.data_b64 && !raw.has(key)) raw.set(key, r.d.data_b64);
    }
    const ex = new Map(), hosts = new Map();
    for (const r of records) {
      for (const id of r.ex || []) ex.set(id, (ex.get(id) || 0) + 1);
      for (const u of (r.ix && r.ix.urls) || []) hosts.set(u, (hosts.get(u) || 0) + 1);
      for (const h of (r.ix && r.ix.hosts) || []) if (![...hosts.keys()].some((u) => u.includes(h))) hosts.set(h, (hosts.get(h) || 0) + 1);
    }
    $("profile-intel-box").hidden = !ex.size && !hosts.size;
    const camp = currentProfile.campaign;
    renderServers((camp && camp.servers) || [], camp ? camp.sources : 0, "profile", "detail");
    if (camp) $("profile-servers-hint").textContent = `${camp.sources.toLocaleString()} sources sent the same download command · oldest first, never contacted`;
    $("profile-exploits").replaceChildren(...[...ex.entries()].map(([id, n]) => {
      const x = state.exploits[id];
      const cves = x ? x.cves.map((c) => c.id + (c.kev ? " (KEV)" : "")).join(", ") : "";
      const epss = x ? Math.max(0, ...x.cves.map((c) => (c.epss ? c.epss.epss : 0))) : 0;
      return li(`${exploitName(id)}${cves ? " · " + cves : ""}${epss ? ` · EPSS ${Math.round(epss * 100)}%` : ""}`, n, () => { $("f-exploit").value = id; filtersChanged(); }, isKev(id) ? "listed" : "");
    }));
    $("profile-hosts").replaceChildren(...[...hosts.entries()].map(([h, n]) => {
      const item = document.createElement("li");
      const code = document.createElement("code");
      code.textContent = h;
      const count = Object.assign(document.createElement("span"), { className: "n", textContent: n > 1 ? `×${n}` : "" });
      item.append(code, count);
      checkUrlhaus(h, item, ip);
      return item;
    }));
    const sessions = records.filter((r) => r.k === "session").slice(-8).reverse();
    $("profile-shell-box").hidden = !sessions.length;
    $("profile-shell").replaceChildren(...sessions.map((r) => {
      const d = r.d || {};
      const item = document.createElement("li");
      const head = document.createElement("div");
      head.className = "dx-head";
      const login = (d.logins || []).map(([u, pw]) => credLabel(u, pw)).join(", ");
      head.textContent = `${new Date(r.t * 1000).toLocaleString([], { hour12: false })} · port ${r.dp} · ${d.logged_in ? "logged in" : "login refused"}${login ? " as " + login : ""} · ${(d.commands || []).length} commands · ended: ${d.ended || "?"}`;
      if (d.telnet_neg && d.telnet_neg.length) head.append(` · telnet neg ${d.telnet_neg.join(" ")}`);
      const chef = chefLink(d.data_b64);
      if (chef) head.append(" ", chef);
      const pre = document.createElement("pre");
      pre.className = "shell-log";
      pre.textContent = (d.commands || []).map((c) => "# " + c).join("\n") || "(no commands)";
      const controls = document.createElement("div");
      controls.className = "replay";
      const play = Object.assign(document.createElement("button"), { className: "btn small", textContent: "▶ Replay" });
      const speed = document.createElement("select");
      speed.className = "speed";
      for (const v of [1, 4, 16]) speed.append(new Option(`×${v}`, v));
      speed.title = (d.times_ms || []).length ? "With the real pauses between commands (at most 4 s each)" : "This antenna did not keep the timing: half a second per line";
      play.addEventListener("click", () => { pre.hidden = true; replaySession(d, item); });
      controls.append(play, " ", speed);
      item.append(head, controls, pre);
      if ((d.downloads || []).length) {
        item.append(Object.assign(document.createElement("p"), { className: "hint", textContent: `Wanted to download from: ${d.downloads.join(", ")} (nothing was fetched; sizes and progress in the replies are made up).` }));
      }
      for (const b of d.elf || []) {
        const p = document.createElement("p");
        p.className = "elf";
        p.append(Object.assign(document.createElement("b"), { textContent: "⬇ ELF written with echo" }), ` ${b.path} · ${b.bytes} bytes · `);
        const code = Object.assign(document.createElement("code"), { textContent: "SHA-256 " + b.sha256 });
        const vt = Object.assign(document.createElement("a"), { href: "https://www.virustotal.com/gui/file/" + b.sha256, target: "_blank", rel: "noopener", textContent: "VirusTotal" });
        p.append(code, " ", vt);
        item.append(p);
      }
      return item;
    }));
    const dxs = new Map();
    for (const r of records) {
      if (!r.dx) continue;
      const key = JSON.stringify([r.dx.protocol, r.dx.fields, r.dx.ja4 || ""]);
      const seen = dxs.get(key);
      if (seen) seen.n += 1; else dxs.set(key, { dx: r.dx, n: 1, port: r.dp, b64: r.d && (r.d.data_b64 || r.d.bytes_b64) });
    }
    $("profile-dx-box").hidden = !dxs.size;
    $("profile-dx").replaceChildren(...[...dxs.values()].slice(0, 12).map(({ dx, n, port, b64 }) => {
      const item = document.createElement("li");
      const head = document.createElement("div");
      head.className = "dx-head";
      head.textContent = `${dx.protocol}${port ? " · port " + port : ""}${n > 1 ? ` · ×${n}` : ""}`;
      const chef = chefLink(b64);
      if (chef) head.append(" ", chef);
      const dl = document.createElement("dl");
      dl.className = "kv";
      const fields = [...dx.fields];
      if (dx.ja4) fields.push(["JA4", dx.ja4]);
      fillKv(dl, fields);
      item.append(head, dl);
      const tlsPattern = dx.ja4 && (p.patterns || []).find((pt) => pt.kind === "tls" && pt.label.startsWith("JA4 " + dx.ja4));
      if (tlsPattern) {
        const a = Object.assign(document.createElement("button"), { className: "btn small", textContent: `Sources with this JA4 (${tlsPattern.sources})` });
        a.addEventListener("click", () => { $("detail").close(); showPattern("tls", tlsPattern.id); });
        item.append(a);
      }
      if (dx.hint) item.append(Object.assign(document.createElement("p"), { className: "hint", textContent: dx.hint }));
      return item;
    }));
    const sampleList = $("profile-payloads");
    sampleList.replaceChildren(...[...samples.entries()].sort((a, b) => b[1] - a[1]).slice(0, 30).map(([k, n]) => {
      const item = document.createElement("li");
      const code = document.createElement("code");
      code.textContent = k;
      const count = document.createElement("span");
      count.className = "n";
      count.textContent = n > 1 ? `×${n}` : "";
      item.append(code, count);
      const link = chefLink(raw.get(k));
      if (link) item.append(" ", link);
      return item;
    }));
    if (!samples.size) sampleList.append(li("nothing but connection attempts", ""));

    const creds = p.credentials || [];
    $("profile-creds-box").hidden = !creds.length;
    const only = Object.keys(p.services || {}).length === 1 ? Object.keys(p.services)[0] : "";
    $("profile-creds").replaceChildren(...creds.map(([u, pw, n]) => li(credLabel(u, pw, only), n > 1 ? n : "")));

    $("profile-patterns").replaceChildren(...(p.patterns || []).map((pt) =>
      li(`${patternTitle(pt)}${pt.common ? " · common" : ""}`,
         pt.n ? `×${pt.n} · ${pt.sources} src` : `${pt.sources} src`,
         () => { $("detail").close(); showPattern(pt.kind, pt.id); }, pt.common ? "common" : "")));
    if (!(p.patterns || []).length) $("profile-patterns").append(li("none yet", ""));

    $("profile-neighbours").replaceChildren(...(p.neighbours || []).slice(0, 20).map((n) =>
      li(`${n.ip}${n.listed && n.listed.length ? " · listed" : ""}${n.research ? " · " + n.research : ""}`, n.n,
         () => openProfile(n.ip), n.listed && n.listed.length ? "listed" : "")));
    if (!(p.neighbours || []).length) $("profile-neighbours").append(li("no other source nearby", ""));

    renderFamilies(p, records);
    setTabCount("ptab-n-content", records.filter((r) => r.k === "payload" || r.k === "session" || r.k === "decoy").length);
    setTabCount("ptab-n-relations", (p.patterns || []).length);
    const body = $("profile-records");
    body.replaceChildren(...records.slice(-100).reverse().map((r) => {
      const tr = document.createElement("tr");
      const ports = eventPorts(r);
      tr.append(td(new Date(r.t * 1000).toLocaleString([], { hour12: false }), "dim"), td(r.a, "dim"),
        td(ports.length === 1 ? ports[0] : ports.length + " ports"), td(r.k, "dim"), td(r.x || ""));
      return tr;
    }));
  }

  async function lookup(ip) {
    const kv = $("lookup-kv"), note = $("lookup-note");
    kv.replaceChildren();
    note.textContent = "Looking up…";
    try {
      const r = await fetch("/api/lookup/" + encodeURIComponent(ip));
      if (!r.ok) { note.textContent = await r.text(); return; }
      const d = await r.json();
      if (detailEvent && detailEvent.ip !== ip) return;
      if (!d.found) {
        note.textContent = "Not in InternetDB: no open services seen on this address.";
        return;
      }
      fillKv(kv, [
        ["Open ports", (d.ports || []).join(", ")],
        ["Tags", (d.tags || []).join(", ")],
        ["Hostnames", (d.hostnames || []).slice(0, 10).join(", ")],
        ["Vulnerabilities", (d.vulns || []).slice(0, 30).join(", "), "bad"],
        ["Software", (d.cpes || []).slice(0, 10).join(", ")],
      ]);
      note.textContent = `${d.source}, ${d.cached ? "cached" : "just now"}; free for non-commercial use.`;
    } catch (err) {
      note.textContent = "Lookup failed.";
    }
  }

  /* ---------------------------------------------------- compare / network */

  function percent(v) { return v === null || v === undefined ? "–" : Math.round(v * 100) + "%"; }

  function column(title, rows) {
    const sec = document.createElement("section");
    const h = document.createElement("h3");
    h.textContent = title;
    const dl = document.createElement("dl");
    dl.className = "kv";
    fillKv(dl, rows);
    sec.append(h, dl);
    return sec;
  }

  function profileRows(p, shared) {
    const sharedPorts = new Set(shared.shared_ports || []);
    const sharedPatterns = new Set((shared.shared_patterns || []).map((x) => x.id));
    const rh = p.rhythm;
    return [
      ["Place", [p.country, p.cc].filter(Boolean).join(" ")],
      ["Network", p.asn ? `AS${p.asn} ${p.org || ""}` : ""],
      ["IoC lists", (p.listed || []).join(", ") || "none"],
      ["Research", p.research],
      ["Your label", labelOf(p.ip)],
      ["First seen", new Date(p.first * 1000).toLocaleString([], { hour12: false })],
      ["Last seen", new Date(p.last * 1000).toLocaleString([], { hour12: false })],
      ["Records", `${p.n} (${Object.entries(p.kinds || {}).map(([k, v]) => `${k} ${v}`).join(" · ")})`],
      ["Rhythm", rh ? `${rh.kind}, every ${duration(rh.median_s)}` : ""],
      ["Port order", p.sweep],
      ["Ports", (p.ports || []).slice(0, 20).map(([port]) => (sharedPorts.has(port) ? `[${port}]` : port)).join(" ")],
      ["Patterns", (p.patterns || []).map((x) => `${sharedPatterns.has(x.id) ? "● " : "○ "}${patternTitle(x)}`).join("\n")],
      ["Antennas", (p.antennas || []).join(", ")],
    ];
  }

  async function compareSources(a, b) {
    const r = await fetch(`/api/compare/sources?a=${encodeURIComponent(a)}&b=${encodeURIComponent(b)}`);
    if (!r.ok) { toast({ type: "info", title: "Cannot compare", detail: await r.text() }); return; }
    const d = await r.json();
    const same = d.same;
    const sum = $("compare-summary");
    sum.replaceChildren(
      badge(`ports in common ${percent(same.ports)}`),
      badge(`patterns in common ${percent(same.patterns)}`),
      badge(same.tcp_fingerprint ? "same TCP fingerprint" : "different TCP fingerprint", same.tcp_fingerprint ? "match" : "dim"),
      badge(same.network ? "same network" : "different network", same.network ? "match" : "dim"),
      badge(same.country ? "same country" : "different country", same.country ? "" : "dim"),
      badge(same.overlap_s ? `active together for ${duration(same.overlap_s)}` : "never active at the same time", same.overlap_s ? "" : "dim"));
    if (same.days) sum.append(badge(`${same.days.length} day${same.days.length === 1 ? "" : "s"} seen both`));
    const body = $("compare-body");
    body.replaceChildren(column(d.a.ip, profileRows(d.a, same)), column(d.b.ip, profileRows(d.b, same)));
    const note = document.createElement("p");
    note.className = "hint";
    note.textContent = "[port] and ● mark what the two share. Sharing a fingerprint, a payload and a port set at the same time is a strong hint of one tool, often one operator; sharing only a country or a network is not.";
    body.append(note);
    if ($("detail").open) $("detail").close();
    $("compare").showModal();
  }

  async function comparePatterns(a, b) {
    const r = await fetch(`/api/compare/patterns?a=${a}&b=${b}&w=${windowSeconds()}`);
    if (!r.ok) { toast({ type: "info", title: "Cannot compare", detail: await r.text() }); return; }
    const d = await r.json();
    const same = d.same;
    $("compare-summary").replaceChildren(
      badge(`${same.members} sources in both (${percent(same.members_jaccard)})`, same.members ? "match" : "dim"),
      badge(same.activity_correlation === null ? "activity: not enough data" : `activity moves together ${percent(same.activity_correlation)}`),
      badge(same.countries.length ? `countries in common: ${same.countries.join(", ")}` : "no country in common", same.countries.length ? "" : "dim"));
    const rows = (p) => [
      ["Kind", KIND_LABELS[p.kind] || p.kind], ["Sources", p.sources], ["Records", p.records],
      ["Countries", p.countries.map(([c, n]) => `${c} ${n}`).join(" · ")],
      ["Networks", p.networks.map(([c, n]) => `${c} ${n}`).join(" · ")],
      ["First", p.first ? new Date(p.first * 1000).toLocaleString([], { hour12: false }) : ""],
      ["Last", p.last ? new Date(p.last * 1000).toLocaleString([], { hour12: false }) : ""],
    ];
    const body = $("compare-body");
    body.replaceChildren(column(d.a.label, rows(d.a)), column(d.b.label, rows(d.b)));
    if (same.shared_members.length) {
      const h = document.createElement("h3");
      h.textContent = "Sources in both";
      const ol = document.createElement("ol");
      ol.className = "tops";
      ol.replaceChildren(...same.shared_members.slice(0, 60).map((ip) => li(ip, "", () => { $("compare").close(); openProfile(ip); })));
      const sec = document.createElement("section");
      sec.append(h, ol);
      body.append(sec);
    }
    $("compare").showModal();
  }

  let networkMembers = [];
  async function openNetwork(q) {
    const params = new URLSearchParams(q);
    const r = await fetch("/api/network?" + params);
    if (!r.ok) { toast({ type: "info", title: "Network", detail: await r.text() }); return; }
    const d = await r.json();
    $("network-title").textContent = d.name;
    const asn = q.asn ? String(q.asn).replace(/^as/i, "") : null;
    const net = q.net || null;
    extLinks($("network-links"), asn ? [
      ["bgp.tools", `https://bgp.tools/as/${asn}`], ["Hurricane Electric", `https://bgp.he.net/AS${asn}`],
      ["RIPEstat", `https://stat.ripe.net/AS${asn}`], ["PeeringDB", `https://www.peeringdb.com/asn/${asn}`],
    ] : net ? [["bgp.tools", `https://bgp.tools/prefix/${net}`], ["RIPEstat", `https://stat.ripe.net/${net}`]] : []);
    networkMembers = d.members.map((m) => m.ip);
    const b = $("network-badges");
    b.replaceChildren(badge(`${d.sources} sources in the last hours`));
    if (d.sources) {
      b.append(badge(`${d.records.toLocaleString()} records`));
      if (d.listed) b.append(badge(`${d.listed} listed`, "listed"));
      if (d.research) b.append(badge(`${d.research} research scanners`, "research"));
      if (d.countries.length) b.append(badge(d.countries.map(([c, n]) => `${c} ${n}`).join(" · ")));
    }
    const hours = $("network-hours");
    drawActivity(hours, d.hours && d.hours.length ? d.hours : [[Math.floor(Date.now() / 1000), 0]], 3600);
    $("network-days-box").hidden = !(d.days && d.days.length);
    if (d.days && d.days.length) drawDays($("network-days"), d.days, d.since, null);
    $("network-ports").replaceChildren(...(d.ports || []).map(([p, n]) => li(String(p), n)));
    $("network-subnets").replaceChildren(...(d.subnets || []).map(([net, n]) => li(net, n, () => openNetwork({ net }))));
    $("network-patterns").replaceChildren(...(d.patterns || []).map((p) =>
      li(`${patternTitle(p)}`, p.sources, () => { $("network").close(); showPattern(p.kind, p.id); })));
    $("network-members").replaceChildren(...(d.members || []).slice(0, 60).map((m) =>
      li(`${m.ip} ${m.cc || ""}${m.listed.length ? " · listed" : ""}${labelOf(m.ip) ? " · " + labelOf(m.ip) : ""}`, m.n,
         () => { $("network").close(); openProfile(m.ip); }, m.listed.length ? "listed" : "")));
    if ($("detail").open) $("detail").close();
    if (!$("network").open) $("network").showModal();
  }
  $("network-show").addEventListener("click", () => {
    $("f-src").value = networkMembers.slice(0, 500).join(", ");
    filtersChanged();
    $("network").close();
  });

  function drawTiming(canvas, d) {
    canvas.width = Math.max(200, canvas.clientWidth);
    const rowH = 8;
    canvas.height = Math.max(20, d.members.length * rowH + 14);
    const ctx = canvas.getContext("2d");
    const w = canvas.width, h = canvas.height;
    ctx.fillStyle = "#14181c";
    ctx.fillRect(0, 0, w, h);
    const t0 = d.from, t1 = d.to;
    d.members.forEach((m, i) => {
      ctx.fillStyle = i % 2 ? "#181d22" : "#14181c";
      ctx.fillRect(0, i * rowH, w, rowH);
      ctx.fillStyle = m.listed ? COLORS.listed : COLORS.unlisted;
      for (const t of m.times) {
        const x = (t - t0) / (t1 - t0 + 1) * w;
        ctx.fillRect(x, i * rowH + 1, 2, rowH - 2);
      }
    });
    ctx.fillStyle = COLORS.text;
    ctx.font = "10px ui-monospace, monospace";
    ctx.fillText(new Date(t0 * 1000).toLocaleTimeString([], { hour12: false }), 2, h - 2);
    ctx.fillText("now", w - 24, h - 2);
  }

  /* ---------------------------------------------------------------- mirror */

  async function loadMirror(refresh) {
    const box = $("st-mirror");
    box.replaceChildren(Object.assign(document.createElement("p"), { className: "hint", textContent: "Asking…" }));
    let d;
    try {
      const r = await fetch("/api/mirror" + (refresh ? "?refresh=1" : ""));
      if (!r.ok) { box.firstChild.textContent = await r.text(); return; }
      d = await r.json();
    } catch (err) { box.firstChild.textContent = "the console did not answer"; return; }
    box.replaceChildren();
    for (const a of d.antennas) {
      const head = document.createElement("p");
      head.className = "mirror-head";
      const db = a.internetdb || {};
      head.textContent = `${a.name} · ${a.ip || "address unknown"}` +
        (a.share_seen !== null && a.share_seen !== undefined ? ` · search engines see ${a.share_seen}% of what it exposes` : "") +
        (a.tags.length ? ` · tags: ${a.tags.join(", ")}` : "") + (a.listed && a.listed.length ? ` · listed: ${a.listed.join(", ")}` : "");
      const table = document.createElement("table");
      table.className = "tp-table mirror";
      const hr = document.createElement("tr");
      hr.append(...["Port", "Antenna", "Search engines"].map((t) => Object.assign(document.createElement("th"), { textContent: t })));
      table.append(hr);
      for (const p of a.ports) {
        const tr = document.createElement("tr");
        const cls = p.exposed && p.seen ? "" : "dim";
        tr.append(...[String(p.port), p.what || "not the antenna", p.seen ? "seen" : "not seen"].map((t) => Object.assign(document.createElement("td"), { textContent: t, className: cls })));
        if (p.seen && !p.exposed) tr.classList.add("odd");
        table.append(tr);
      }
      box.append(head, table);
      for (const n of a.notes) box.append(Object.assign(document.createElement("p"), { className: "hint", textContent: n }));
      if (db.vulns && db.vulns.length) box.append(Object.assign(document.createElement("p"), { className: "hint", textContent: `CVEs attributed to the address by InternetDB: ${db.vulns.slice(0, 10).join(", ")}. On an antenna these come from the banners its decoys show, not from real software.` }));
      if (a.lookup_error) box.append(Object.assign(document.createElement("p"), { className: "hint bad", textContent: a.lookup_error }));
    }
    box.append(Object.assign(document.createElement("p"), { className: "hint", textContent: `Checked ${new Date(d.at * 1000).toLocaleString([], { hour12: false })}${d.cached ? " (kept from earlier)" : ""}. Source: Shodan InternetDB.` }));
  }
  $("mirror-refresh").addEventListener("click", () => loadMirror(true));

  /* ---------------------------------------------------------------- tarpit */

  const REASONS = {
    client_closed: "the client gave up (often a timeout waiting for a real banner)",
    max_duration: "held until the time limit: a client that never gave up",
    write_timeout: "the client stopped reading",
    shutdown: "the antenna restarted",
  };

  // --- Trends: hand-drawn SVG charts from the compact daily/hourly rollup ---------------------
  const SVGNS = "http://www.w3.org/2000/svg";
  let trendDays = 7;

  function svgEl(name, attrs) {
    const e = document.createElementNS(SVGNS, name);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    return e;
  }

  function trendNum(v) {
    if (v >= 1e6) return (v / 1e6).toFixed(1).replace(/\.0$/, "") + "M";
    if (v >= 1e3) return (v / 1e3).toFixed(1).replace(/\.0$/, "") + "k";
    return String(Math.round(v));
  }

  function trendNiceMax(v) {
    if (v <= 0) return 1;
    const p = 10 ** Math.floor(Math.log10(v)), n = v / p;
    return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p;
  }

  // Days are counted in UTC: written in local time, they would be off by one west of Greenwich.
  function trendDate(epoch, unit) {
    const d = new Date(epoch * 1000);
    if (unit === 3600) {
      return `${d.toLocaleDateString([], { day: "numeric", month: "short" })} ${String(d.getHours()).padStart(2, "0")}:00`;
    }
    const day = d.toLocaleDateString([], { day: "numeric", month: "short", timeZone: "UTC",
      ...(trendDays > 180 ? { year: "numeric" } : {}) });
    return unit === WEEK ? `week from ${day}` : day;
  }
  const WEEK = 7 * 86400;
  const TREND_UNIT = { 3600: "hour", 86400: "day", [WEEK]: "week" };

  // One chart: a legend that names each line with its total, a crosshair that reads the values under
  // the pointer (or the arrow keys), and the same numbers as a table for who cannot use the lines.
  function trendChart(title, buckets, series, unit, peak) {
    const wrap = document.createElement("section");
    wrap.className = "trend-chart";
    // Sources of different days overlap, so they are not added up: the busiest one is shown.
    const total = (s) => peak ? Math.max(0, ...s.values) : s.values.reduce((a, b) => a + b, 0);
    const range = peak ? peak : "whole range";
    const legend = document.createElement("div");
    legend.className = "trend-legend";
    const readout = series.map((s) => {
      const item = document.createElement("span");
      const sw = document.createElement("i");
      sw.style.background = s.color;
      const n = Object.assign(document.createElement("b"), { textContent: trendNum(total(s)) });
      item.append(sw, s.name + " ", n);
      legend.append(item);
      return n;
    });
    const when = Object.assign(document.createElement("span"), { className: "when", textContent: range });
    const head = document.createElement("div");
    head.className = "trend-head";
    head.append(Object.assign(document.createElement("h3"), { textContent: title }), when);
    // Drawn at the size it is shown, so that the labels keep their size in a narrow panel.
    const wide = document.querySelector(".layout").classList.contains("trends-wide");
    const W = Math.max(300, (($("trend-charts").clientWidth || 440) - 24 - (wide ? 28 : 0)) / (wide ? 2 : 1));
    const H = wide ? 210 : 170, L = 40, R = 10, Tp = 8, Bp = 22, n = buckets.length;
    const max = trendNiceMax(Math.max(1, ...series.flatMap((s) => s.values)));
    const x = (i) => L + (n <= 1 ? 0 : (W - L - R) * i / (n - 1));
    const y = (v) => Tp + (H - Tp - Bp) * (1 - v / max);
    const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart", role: "img", tabindex: "0",
      "aria-label": `${title}: ${series.map((s) => `${s.name} ${trendNum(total(s))}`).join(", ")}. Arrow keys read it point by point.` });
    for (const gv of [0, max / 2, max]) {
      svg.append(svgEl("line", { x1: L, y1: y(gv), x2: W - R, y2: y(gv), class: "grid" }));
      const t = svgEl("text", { x: L - 6, y: y(gv) + 4, class: "ylab" });
      t.textContent = trendNum(gv);
      svg.append(t);
    }
    const ticks = W > 640 ? [0, n >> 2, n >> 1, (3 * n) >> 2, n - 1] : [0, n >> 1, n - 1];
    [...new Set(ticks)].forEach((i, k, all) => {
      const t = svgEl("text", { x: x(i), y: H - 6, class: "xlab " + (k === 0 ? "first" : k === all.length - 1 ? "last" : "") });
      t.textContent = trendDate(buckets[i], unit).replace("week from ", "");
      svg.append(t);
    });
    for (const s of series) {
      svg.append(svgEl("polyline", { points: s.values.map((v, i) => `${x(i)},${y(v)}`).join(" "),
        fill: "none", stroke: s.color, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round",
        ...(s.dash ? { "stroke-dasharray": "3 5" } : {}) }));
      if (n === 1) svg.append(svgEl("circle", { cx: x(0), cy: y(s.values[0]), r: 4, fill: s.color }));
    }
    const cross = svgEl("line", { y1: Tp, y2: H - Bp, class: "cross", visibility: "hidden" });
    svg.append(cross);
    let at = null;
    const read = (i) => {
      at = i;
      cross.setAttribute("visibility", i === null ? "hidden" : "visible");
      if (i !== null) { cross.setAttribute("x1", x(i)); cross.setAttribute("x2", x(i)); }
      when.textContent = i === null ? range : trendDate(buckets[i], unit);
      series.forEach((s, k) => { readout[k].textContent = i === null ? trendNum(total(s)) : s.values[i].toLocaleString(); });
    };
    svg.addEventListener("pointermove", (ev) => {
      const r = svg.getBoundingClientRect();
      const f = ((ev.clientX - r.left) * W / r.width - L) / (W - L - R);
      read(Math.min(n - 1, Math.max(0, Math.round(f * (n - 1)))));
    });
    svg.addEventListener("pointerleave", () => read(null));
    svg.addEventListener("blur", () => read(null));
    svg.addEventListener("keydown", (ev) => {
      const step = { ArrowLeft: -1, ArrowRight: 1 }[ev.key];
      if (!step) return;
      ev.preventDefault();
      read(at === null ? n - 1 : Math.min(n - 1, Math.max(0, at + step)));
    });
    const table = document.createElement("details");
    table.append(Object.assign(document.createElement("summary"), { textContent: "Table" }));
    table.addEventListener("toggle", () => {
      if (!table.open || table.children.length > 1) return;
      const t = document.createElement("table");
      const row = (tag, cells) => {
        const tr = document.createElement("tr");
        tr.append(...cells.map((c) => Object.assign(document.createElement(tag), { textContent: c })));
        return tr;
      };
      t.append(row("th", ["", ...series.map((s) => s.name)]),
        ...buckets.map((b, i) => row("td", [trendDate(b, unit), ...series.map((s) => s.values[i].toLocaleString())])).reverse());
      const box = Object.assign(document.createElement("div"), { className: "trend-table", tabIndex: 0 });
      box.append(t);
      table.append(box);
    });
    wrap.append(head, legend, svg, table);
    return wrap;
  }

  // The answer holds two periods of n points each, the asked one last. Split them, and for the long
  // ranges put the days together in weeks, which read better than hundreds of points.
  function splitTrend(d, n) {
    const cut = Math.max(0, d.buckets.length - n);
    const all = d.records["*"] || [];
    const began = all.findIndex((v) => v > 0);  // before this, nothing was measured
    const out = { unit: d.unit, buckets: d.buckets.slice(cut), records: {}, sources: {}, before: null,
                  began: began > cut ? d.buckets[began] : null };
    for (const part of ["records", "sources"]) {
      for (const [k, v] of Object.entries(d[part])) out[part][k] = v.slice(cut);
    }
    // The period before counts only if it was measured whole. The point still running is left out
    // on both sides, so a morning is not compared with a day.
    if (cut >= n && began >= 0 && began <= cut - n + 1) {
      const sum = (v) => v ? v.slice(0, -1).reduce((a, b) => a + b, 0) : 0;
      const prev = (v) => v ? v.slice(cut - n, cut) : null;
      out.before = { line: prev(all) };
      const now = (v) => v ? v.slice(cut) : null;
      out.change = (part, key) => [sum(now(d[part][key])), sum(prev(d[part][key]))];
    }
    const skip = began > cut ? began - cut : 0;
    if (skip) {
      out.buckets = out.buckets.slice(skip);
      for (const part of ["records", "sources"]) for (const k in out[part]) out[part][k] = out[part][k].slice(skip);
    }
    if (n > 180 && out.buckets.length > 21) weekly(out);
    return out;
  }

  function weekly(t) {
    const first = t.buckets.length % 7;  // whole weeks, counted back from today
    const weeks = (v) => { const w = []; for (let i = first; i < v.length; i += 7) w.push(v.slice(i, i + 7)); return w; };
    const add = (w) => w.reduce((a, b) => a + b, 0);
    t.buckets = weeks(t.buckets).map((w) => w[0]);
    for (const k in t.records) t.records[k] = weeks(t.records[k]).map(add);
    for (const k in t.sources) t.sources[k] = weeks(t.sources[k]).map((w) => Math.round(add(w) / w.length));
    if (t.before) t.before.line = weeks(t.before.line.slice(-7 * t.buckets.length)).map(add);
    t.unit = WEEK;
  }

  const TREND_PERIOD = { 1: "day", 7: "week", 30: "month", 90: "three months", 365: "year", 730: "two years" };

  function trendTiles(t) {
    const box = document.createElement("div");
    box.className = "trend-tiles";
    const mean = (v) => v && v.length ? v.reduce((a, b) => a + b, 0) / v.length : 0;
    const sum = (v) => (v || []).reduce((a, b) => a + b, 0);
    const each = t.unit === 3600 ? "hour" : "day";
    for (const [label, part, key, value] of [
      ["records", "records", "*", sum(t.records["*"])],
      [`sources per ${each}, average`, "sources", "*", mean(t.sources["*"])],
      ["malicious records", "records", "v:malicious", sum(t.records["v:malicious"])],
      ["download commands", "records", "dl:*", sum(t.records["dl:*"])],
    ]) {
      const tile = document.createElement("div");
      let note = "";
      if (t.change) {
        const [now, was] = t.change(part, key);
        const pct = was ? Math.round(100 * (now - was) / was) : null;
        note = pct === null ? (now ? "none before" : "none before either")
          : pct === 0 ? "no change" : `${pct > 0 ? "▲" : "▼"} ${Math.abs(pct).toLocaleString()}%`;
      }
      tile.append(Object.assign(document.createElement("b"), { textContent: trendNum(value) }),
        Object.assign(document.createElement("span"), { textContent: label }),
        Object.assign(document.createElement("small"), { textContent: note }));
      box.append(tile);
    }
    return box;
  }

  function renderTrendCharts(d) {
    const box = $("trend-charts");
    box.replaceChildren();
    const B = d.buckets, unit = d.unit, per = TREND_UNIT[unit];
    const all = d.records["*"] || [];
    const total = (vals) => vals.reduce((a, b) => a + b, 0);
    const pick = (prefix, name, color) => Object.keys(d.records).filter((k) => k.startsWith(prefix))
      .map((k) => ({ name: name(k.slice(prefix.length)), color: color(k.slice(prefix.length)),
                     values: d.records[k], t: total(d.records[k]) }))
      .filter((s) => s.t).sort((a, b) => b.t - a.t);
    // Checked for colour-blind readers in this order; past seven lines nobody can follow a chart.
    const palette = ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23", "#9887ef"];
    const colored = (list) => list.map((s, i) => ({ ...s, color: s.color || palette[i % palette.length] }));
    // Every record has one of these: where all are zero, the count had not started yet.
    const chart = (title, series) => {
      if (!series.length) return;
      const from = B.findIndex((_, i) => series.some((s) => s.values[i]));
      const cut = from > 1 ? from : 0;
      box.append(trendChart(title + (cut ? ` (counted since ${trendDate(B[cut], unit).replace("week from", "the week of")})` : ""),
        B.slice(cut), series.map((s) => ({ ...s, values: s.values.slice(cut) })), unit));
    };
    if (!total(all)) {
      box.append(Object.assign(document.createElement("p"),
        { className: "hint", textContent: "Nothing counted in this range yet. Trends build up as records arrive." }));
      return;
    }
    box.append(trendTiles(d));
    const volume = [{ name: `this ${TREND_PERIOD[trendDays]}`, color: "#338ced", values: all }];
    if (d.before && d.before.line.length === B.length) {
      volume.push({ name: "the one before", color: "#8b98a6", values: d.before.line, dash: true });
    }
    box.append(trendChart(`Records per ${per}`, B, volume, unit));
    if (d.sources["*"]) box.append(trendChart(unit === WEEK ? "Sources per day, average of each week" : `Unique sources per ${per}`, B,
      [{ name: "sources", color: "#8ad4ff", values: d.sources["*"] }], unit, `busiest ${per}`));
    const order = Object.values(CATEGORY_COLORS);
    chart("Records by category", pick("cat:", (k) => CATEGORY_NAMES[k] || k, (k) => CATEGORY_COLORS[k] || "#888")
      .sort((a, b) => order.indexOf(a.color) - order.indexOf(b.color)));
    chart("Records by known service port", colored(pick("dp:", (k) => PORT_NAMES[k] ? `${k} ${PORT_NAMES[k]}` : k, () => null).slice(0, 7)));
    const vcol = { malicious: "#e5484d", suspicious: "#f08c3a", benign: "#3cc6b0", unknown: "#8b98a6" };
    chart("Records by verdict", pick("v:", (k) => k, (k) => vcol[k] || "#888"));
    const lcol = ["#66717d", "#94762f", "#c49a35", "#f2c14e"];  // one hue, brighter as it matters more
    chart("Records by interest level", pick("lvl:", (k) => "level " + k, (k) => lcol[+k] || "#888").sort((a, b) => a.name < b.name ? -1 : 1));
    chart("Top countries (records)", colored(pick("cc:", (k) => k, () => null).slice(0, 6)));
    chart("Top ASNs (records)", colored(pick("as:", (k) => "AS" + k, () => null).slice(0, 6)));
    const named = Object.keys(d.records).filter((k) => k.startsWith("dl:") && k !== "dl:*" && total(d.records[k])).length;
    if (named) {
      const logins = colored(pick("dl:", (k) => k, () => null).filter((s) => s.name !== "*").slice(0, 6));
      const every = named > 1 ? [{ name: "all", color: "#dfe6ee", values: d.records["dl:*"] }] : [];
      box.append(trendChart("Download commands after a login, by login", B, [...every, ...logins], unit));
    }
  }

  let trendAsked = 0;
  async function loadTrends() {
    const asked = ++trendAsked;
    const gran = trendDays <= 7 ? "hour" : "day";
    const step = gran === "hour" ? 3600 : 86400;
    const n = trendDays * 86400 / step;
    const to = Math.floor(Date.now() / 1000);
    $("trend-note").textContent = "loading…";
    const r = await fetch(`/api/timeline?from=${to - (2 * n - 1) * step}&to=${to}&granularity=${gran}`);
    const d = r.ok ? await r.json() : await r.text();
    if (asked !== trendAsked) return;  // another range was chosen meanwhile
    if (!r.ok) {
      $("trend-charts").replaceChildren();
      $("trend-note").textContent = d;
      return;
    }
    const t = splitTrend(d, n);
    $("trend-note").textContent = [`by ${TREND_UNIT[t.unit]}`,
      t.began ? `counted since ${trendDate(t.began, step)}` : "",
      t.change ? `compared with the ${TREND_PERIOD[trendDays]} before` : ""].filter(Boolean).join(" · ");
    renderTrendCharts(t);
  }

  for (const b of document.querySelectorAll(".trend-controls [data-range]")) {
    b.addEventListener("click", () => {
      for (const x of document.querySelectorAll(".trend-controls [data-range]")) {
        x.setAttribute("aria-pressed", String(x === b));
      }
      trendDays = +b.dataset.range;
      loadTrends();
    });
  }
  // Over the map, where two charts fit side by side.
  function widenTrends(on) {
    document.querySelector(".layout").classList.toggle("trends-wide", on);
    $("trend-wide").setAttribute("aria-pressed", String(on));
  }
  $("trend-wide").addEventListener("click", () => {
    widenTrends($("trend-wide").getAttribute("aria-pressed") !== "true");
    loadTrends();
  });
  setInterval(() => {  // not while someone is reading a chart
    const tab = $("tab-trends");
    if (!tab.hidden && !document.hidden && !tab.matches(":hover, :focus-within")) loadTrends();
  }, 300000);

  async function loadTarpit() {
    const r = await fetch(`/api/tarpit?w=${windowSeconds()}`);
    if (!r.ok) { $("tp-badges").replaceChildren(badge(await r.text(), "dim")); return; }
    const d = await r.json();
    const came = d.ports.reduce((n, p) => n + p.entered, 0);
    $("tp-badges").replaceChildren(
      badge(`${d.knocked} knocked`), badge(`${came} came in`),
      badge(`${d.connections} connections`), badge(`held ${duration(d.held_s)}`),
      ...(d.open ? [badge(`${d.open} still held`, "research")] : []));
    const head = document.createElement("tr");
    head.append(...["Port", "Knocked", "Came in", "Median", "90%", "Longest", "Held"].map((t) => Object.assign(document.createElement("th"), { textContent: t })));
    const rows = d.ports.map((p) => {
      const tr = document.createElement("tr");
      const pct = p.knocked ? ` (${Math.round(100 * p.entered / p.knocked)}%)` : "";
      const cells = [`${p.port}${p.style ? " " + p.style : ""}`, p.knocked, `${p.entered}${pct}`,
        p.median_s === null ? "" : duration(p.median_s), p.p90_s === null ? "" : duration(p.p90_s),
        p.max_s === null ? "" : duration(p.max_s), duration(p.held_s)];
      tr.append(...cells.map((c) => Object.assign(document.createElement("td"), { textContent: String(c) })));
      pressable(tr, () => setField("f-ports", String(p.port), false));
      return tr;
    });
    $("tp-ports").replaceChildren(head, ...rows);
    const maxB = Math.max(1, ...d.buckets.map((b) => b[1]));
    $("tp-buckets").replaceChildren(...d.buckets.map(([label, n]) => {
      const item = li(label, n);
      const bar = document.createElement("span");
      bar.className = "bar-fill";
      bar.style.width = `${100 * n / maxB}%`;
      item.append(bar);
      return item;
    }));
    const reasons = {};
    for (const p of d.ports) for (const [k, n] of Object.entries(p.reasons)) reasons[k] = (reasons[k] || 0) + n;
    fillKv($("tp-reasons"), Object.entries(reasons).sort((a, b) => b[1] - a[1]).map(([k, n]) => [`${k} ${n}`, REASONS[k] || "—"]));
    const ants = Object.entries(d.antennas || {});
    fillKv($("tp-antennas"), ants.length ? ants.flatMap(([name, c]) => [
      [name, c.uptime_s ? `since it started, ${duration(c.uptime_s)} ago` : ""],
      ["  refused", `${c.refused_limit} connections over the per-source or total limit`],
      ["  throttled", `${c.throttled} times the bandwidth cap held back a write`],
      ["  held", duration(c.seconds)],
    ]) : [["antennas", "no counters yet (asked once a minute)"]]);
    $("tp-held").replaceChildren(...d.held.map((s) => {
      const who = [s.research, s.org, s.cc].filter(Boolean).join(" · ");
      return li(`${s.ip}${who ? "  " + who : ""}`, `${duration(s.held_s)} · ${s.connections}×`, () => openProfile(s.ip));
    }));
    if (!d.held.length) $("tp-held").append(li("nothing in this window", ""));
  }
  setInterval(() => { if (!$("tab-tarpit").hidden) loadTarpit(); }, 60000);

  /* ------------------------------------------------------- explanations */

  let knowledge = null;
  async function loadKnowledge() {
    try { knowledge = await (await fetch("/api/knowledge")).json(); } catch (err) { /* keep the last */ }
  }

  let urlhausChecks = 0;
  async function checkUrlhaus(target, item, ip) {
    if (!(state.status && state.status.urlhaus)) return;
    const host = target.replace(/^[a-z]+:\/\//i, "").split(/[/:?#]/)[0];
    if (!host || urlhausChecks >= 6) return;
    urlhausChecks += 1;
    const tag = document.createElement("span");
    tag.className = "tag";
    tag.textContent = "URLhaus…";
    item.append(" ", tag);
    try {
      const r = await fetch("/api/urlhaus/" + encodeURIComponent(host));
      if (detailEvent.ip !== ip) return;
      if (!r.ok) { tag.textContent = "URLhaus: " + (await r.text()).slice(0, 80); tag.classList.add("dim"); return; }
      const d = await r.json();
      if (!d.found) { tag.textContent = "not in URLhaus"; tag.classList.add("dim"); return; }
      tag.classList.add("kev");
      const what = [...d.threats, ...d.tags.slice(0, 4)].join(", ");
      tag.textContent = `URLhaus: ${d.url_count} URLs${d.online ? `, ${d.online} online` : ""}${what ? " · " + what : ""}`;
      if (d.reference) {
        const a = Object.assign(document.createElement("a"), { href: d.reference, target: "_blank", rel: "noopener noreferrer", textContent: "open" });
        item.append(" ", a);
      }
    } catch (err) { tag.textContent = "URLhaus did not answer"; }
  }

  function km(lat1, lon1, lat2, lon2) {
    const r = Math.PI / 180;
    const a = Math.sin((lat2 - lat1) * r / 2) ** 2 + Math.cos(lat1 * r) * Math.cos(lat2 * r) * Math.sin((lon2 - lon1) * r / 2) ** 2;
    return 12742 * Math.asin(Math.sqrt(a));
  }

  // What the TTL says about the path: hops travelled, and whether that fits where the
  // address is supposed to be.
  function explainHops(p, last) {
    const hops = p.hops || [];
    if (!hops.length) return null;
    const main = hops[0][0];
    const parts = [`The TTL left in its packets says they crossed about ${main} routers to reach the antenna.`];
    const spread = Math.max(...hops.map((h) => h[0])) - Math.min(...hops.map((h) => h[0]));
    if (hops.length > 1 && spread > 6) {
      parts.push("The count changes a lot between packets: several machines behind one address, or packets with forged addresses.");
    }
    const ant = ((state.status && state.status.antennas) || []).find((a) => a.name === last.a);
    const g = last.g || {};
    if (ant && ant.lat !== null && ant.lat !== undefined && g.lat !== undefined) {
      const dist = Math.round(km(ant.lat, ant.lon, g.lat, g.lon));
      parts.push(`It is placed ${dist.toLocaleString()} km from the antenna.`);
      if (main <= 5 && dist > 2500) {
        parts.push("Very few hops for that distance: the location is probably wrong (an address moved to another country, anycast, or a VPN exit), or the packets are forged.");
      } else if (main >= 25 && dist < 1500) {
        parts.push("Many hops for a nearby address: traffic going round through a tunnel or a distant network.");
      }
    }
    return parts.join(" ");
  }

  function explainSource(p, records, last, feeds, cloudLabel) {
    urlhausChecks = 0;
    const box = $("profile-explain-box");
    const k = knowledge;
    if (!k) { box.hidden = true; return; }
    const rows = [];
    const add = (term, text, link) => { if (text) rows.push([term, text, link]); };
    if (p.verdict && verdictText[p.verdict]) add(`Verdict: ${p.verdict}`, verdictText[p.verdict]);
    const org = p.research || last.rs;
    const sentExploits = records.some((r) => r.ex && r.ex.length);
    const sentLogins = records.some((r) => r.cr && r.cr.length);
    if (org) {
      const c = k.scanners[org] || { title: org, notes: [] };
      const parts = [];
      if (c.category) parts.push(`${c.category}: ${c.category_about}`);
      if (c.about) parts.push(c.about);
      for (const n of c.notes) parts.push("· " + n);
      add(`Research scanner: ${c.title}`, parts.join("\n") || "Listed in the OpenFilters collection; nothing more is known here.", c.site);
    }
    const score = p.score || last.sc || last.sl;
    for (const f of feeds) {
      let t = k.lists[f] || "A list added in the console's configuration.";
      if (f === "ipsum" && score) t += ` This address is named by ${score} lists.`;
      add(`Why it is red: ${f}`, t);
    }
    if (feeds.length && org) {
      add("Listed and a declared scanner", sentExploits || sentLogins
        ? `It is also a declared scanner, yet it sent ${sentExploits ? "known exploits" : "logins"}: worth a closer look.`
        : "Both at once usually means the lists caught it for the volume of its scanning. A research scanner sends banners and simple requests, not exploits or logins: check what it sent.");
    } else if (!feeds.length && !org) {
      add("Not in any list", "That does not make it harmless: most scanning comes from addresses no list names yet. What it sent and the patterns it shares say more.");
    }
    if (cloudLabel) add(`Cloud: ${cloudLabel}`, k.badges.cloud);
    if (records.some((r) => r.tor)) add("Tor exit", k.badges.tor);
    const tcp = (p.patterns || []).find((x) => x.kind === "tcp");
    if (tcp) {
      const hint = Object.keys(k.tcp_hints).find((h) => tcp.label.startsWith(h));
      if (hint) add(`TCP: ${hint}`, k.tcp_hints[hint]);
    }
    const hopText = explainHops(p, last);
    if (hopText) add(`Hops: ${p.hops.map(([h, n]) => n > 1 ? `${h} (×${n})` : h).join(", ")}`, hopText);
    if (p.source_ports) add("Source ports (scanner)", p.source_ports.text);
    if (p.source_ports_kernel) add("Source ports (kernel)", p.source_ports_kernel.text);
    if (p.ttl_mix) add("Mixed TTL", `Its own connections arrive with TTL ${p.ttl_mix.map(([ttl, n]) => `${ttl} (×${n})`).join(", ")}: several devices behind the address, or a route that changes. The data cannot tell which.`);
    const POLICY = { any: "accepts any login", listed: "accepts only listed factory passwords", third: "accepts listed factory passwords, and anything on the third try of a connection" };
    if (p.logins) {
      const acc = (p.accepted || []).map(([u, pw, n]) => `${credLabel(u, pw)}${n > 1 ? " ×" + n : ""}`).join(", ");
      add("Got into the shell", `${p.logins} time${p.logins > 1 ? "s" : ""}${acc ? " — accepted " + acc : ""}`);
    }
    if (p.login_phases) {
      const f = p.login_phases;
      add(f.phase === "reuse" ? "Coming back with a known login" : "Looking for logins and reusing them",
        `${f.reused.toLocaleString()} of ${f.sessions.toLocaleString()} shell sessions came straight in with a login that had already worked here, most often ${credLabel(f.login[0], f.login[1])}. ${f.phase === "reuse" ? "It is past looking for passwords: it returns to load its program, as Mirai's loader does." : "It still tries others too."}`);
    }
    const rej = (p.rejected || []).map(([u, pw, n]) => `${credLabel(u, pw)}${n > 1 ? " ×" + n : ""}`).join(", ");
    if (rej) add("Logins refused", rej + (p.login_policy && POLICY[p.login_policy] ? ` — shell ${POLICY[p.login_policy]}` : ""));
    if (p.first_byte && p.first_byte.median_s >= 1) {
      add("Wait before sending", `About ${p.first_byte.median_s} s after the handshake (${p.first_byte.n} connection${p.first_byte.n > 1 ? "s" : ""}${p.first_byte.steady ? ", always about the same" : ""}): it lets the server speak first, for a time that is a trait of the tool.`);
    }
    if (p.targets && p.targets.length) add("Credentials target", p.targets.join(", "));
    if (p.started_with && p.started_with.length) {
      add("Launched together", p.started_with.slice(0, 6).map((o) =>
        `${o.ip}${o.org ? ` (${o.org})` : ""}, ${Math.abs(o.gap_s) < 1 ? `${Math.round(Math.abs(o.gap_s) * 1000)} ms` : `${Math.abs(o.gap_s).toFixed(1)} s`} ${o.gap_s < 0 ? "earlier" : "later"}, same ${o.same.join(", ")}${o.through ? ` (as ${o.through})` : ""}`).join("; ")
        + (p.started_with.length > 6 ? ` and ${p.started_with.length - 6} more` : "") + ". Most likely one operator.");
    }
    if (p.blocked) add("Blocked by the sensor", `${p.blocked.label} — ${p.blocked.count.toLocaleString()} times`);
    if (p.tarpit_timeouts && p.tarpit_timeouts.timeouts && p.tarpit_timeouts.timeouts.length) {
      add("Tarpit timeout", p.tarpit_timeouts.timeouts.map((s) => duration(s)).join(" and ") + " (disconnect time, a trait of the bot)");
    }
    const daily = detailHistory && detailHistory.daily;
    if (daily && daily.regular) {
      add("Comes back on schedule", `On ${daily.days} days it started at about ${daily.time_utc} UTC (within ${daily.spread_min} minutes): a scheduled job, like a cron entry, rather than a person.`);
    }
    if (records.some((r) => (r.ex || []).some(isKev))) add("KEV", k.badges.kev);
    if (records.some((r) => r.ix && r.ix.dropper)) add("Download and run", k.badges.dropper);
    if ((p.patterns || []).some((x) => x.kind === "wordlist")) add("Wordlist", k.badges.wordlist);
    for (const kind of Object.keys(p.kinds || {})) add(`Record kind: ${kind}`, k.kinds[kind]);
    const dl = $("profile-explain");
    dl.replaceChildren(...rows.flatMap(([term, text, link]) => {
      const dt = document.createElement("dt");
      dt.textContent = term;
      if (link) {
        const a = Object.assign(document.createElement("a"), { href: link, target: "_blank", rel: "noopener noreferrer", textContent: link.replace(/^https:\/\//, "") });
        dt.append(" ", a);
      }
      const dd = document.createElement("dd");
      dd.textContent = text;
      return [dt, dd];
    }));
    box.hidden = !rows.length;
  }

  /* ---------------------------------------------------- logins and changes */

  function credLabel(u, pw, service) {
    const show = (v) => v === null || v === undefined ? "(not recorded)" : v === "" ? "(empty)" : v;
    // A password alone: a service that asks for no user name, such as VNC.
    if ((u === null || u === undefined) && pw !== null && pw !== undefined) return `${service === "vnc" ? "VNC password" : "password"}: ${show(pw)}`;
    return `${show(u)} / ${show(pw)}`;
  }

  function searchFor(text) {
    for (const d of ["creds", "changes"]) if ($(d).open) $(d).close();
    $("f-text").value = text;
    filtersChanged();
  }

  async function openCreds() {
    const r = await fetch(`/api/credentials?w=${windowSeconds()}`);
    if (!r.ok) { toast({ type: "info", title: "Logins", detail: await r.text() }); return; }
    const d = await r.json();
    $("creds-empty").hidden = d.sources > 0;
    $("creds-badges").replaceChildren(badge(`${d.sources} sources`),
      badge(`${d.distinct.users} usernames`), badge(`${d.distinct.passwords} passwords`),
      badge(`${d.distinct.pairs} pairs`));
    const row = ([v, srcs, n]) => li(v === "" ? "(empty)" : v, `${srcs} src · ${n}`, () => searchFor(v));
    $("creds-users").replaceChildren(...d.users.map(row));
    $("creds-passwords").replaceChildren(...d.passwords.map(row));
    $("creds-pairs").replaceChildren(...d.pairs.map(([u, pw, srcs, n, id]) =>
      li(credLabel(u, pw), `${srcs} src · ${n}`, () => { $("creds").close(); showPattern("cred", id); })));
    $("creds-services").replaceChildren(...d.services.map(([sv, n]) => li(sv, n)));
    if (!$("creds").open) $("creds").showModal();
    loadPasswords();
  }

  function bars(id, rows) {
    const max = Math.max(1, ...rows.map((r) => r[1]));
    $(id).replaceChildren(...rows.map(([label, n]) => {
      const item = li(label, n);
      const bar = Object.assign(document.createElement("span"), { className: "bar-fill" });
      bar.style.width = `${100 * n / max}%`;
      item.append(bar);
      return item;
    }));
  }

  async function loadPasswords() {
    $("pw-reading").textContent = "Reading the passwords…";
    let d;
    try {
      const r = await fetch(`/api/passwords?w=${windowSeconds()}`);
      if (!r.ok) { $("pw-reading").textContent = await r.text(); return; }
      d = await r.json();
    } catch (err) { $("pw-reading").textContent = "the console did not answer"; return; }
    if (!d.attempts) { $("pw-reading").textContent = "No passwords in this window."; return; }
    bars("pw-shapes", d.shapes);
    bars("pw-lengths", d.lengths);
    $("pw-targeted-box").hidden = !d.targeted.length;
    $("pw-targeted").replaceChildren(...d.targeted.map((t) => li(`${credLabel(t.user, t.password)}  (contains "${t.token}")`, `${t.sources} src`, () => searchFor(t.password), "listed")));
    const head = document.createElement("tr");
    head.append(...["Password", "Sources", "Attempts", "In breaches"].map((t) => Object.assign(document.createElement("th"), { textContent: t })));
    let checked = 0, inBreach = 0, weight = 0, weightIn = 0;
    const rows = d.top.map(([pw, srcs, n, pwned]) => {
      const tr = document.createElement("tr");
      if (pwned !== null && pwned !== undefined) {
        checked += 1; weight += n;
        if (pwned > 0) { inBreach += 1; weightIn += n; }
      }
      tr.append(...[pw === "" ? "(empty)" : pw, srcs, n, pwned === null || pwned === undefined ? "" : pwned ? pwned.toLocaleString() + " times" : "never"].map((v) => Object.assign(document.createElement("td"), { textContent: String(v) })));
      pressable(tr, () => searchFor(pw));
      return tr;
    });
    $("pw-top").replaceChildren(head, ...rows);
    const parts = [`${d.attempts.toLocaleString()} attempts with ${d.distinct.toLocaleString()} different passwords.`];
    const top = d.shapes[0];
    if (top) parts.push(`Most are ${top[0]} (${Math.round(100 * top[1] / d.attempts)}%).`);
    if (checked) {
      const share = Math.round(100 * weightIn / Math.max(1, weight));
      parts.push(share >= 70
        ? `${share}% of the attempts with the most tried passwords use passwords known from breaches: dictionaries built from leaks.`
        : share <= 30
          ? `Only ${share}% of those attempts use passwords known from breaches: mostly factory defaults of devices, or lists of their own.`
          : `${share}% of those attempts use passwords known from breaches: a mix of leaked dictionaries and factory defaults.`);
    }
    if (d.targeted.length) parts.push(d.targeted.length === 1 ? "One password was made for this antenna." : `${d.targeted.length} passwords were made for this antenna.`);
    $("pw-reading").textContent = parts.join(" ");
    $("pw-note").textContent = d.pwned.enabled
      ? `Breach counts from ${d.pwned.source}: only the first five characters of each password's SHA-1 hash leave the console.${d.pwned.error ? " Last error: " + d.pwned.error : ""}`
      : "Breach counts are switched off (lookup.pwned_passwords).";
  }
  $("open-creds").addEventListener("click", openCreds);

  function delta(a, b) {
    const d = a - b;
    return `${a} (${d > 0 ? "+" : ""}${d})`;
  }

  async function openChanges() {
    const r = await fetch(`/api/changes?ago=${$("changes-day").value}`);
    if (!r.ok) { toast({ type: "info", title: "Changes", detail: await r.text() }); return; }
    const d = await r.json();
    const day = new Date(d.day * 1000).toISOString().slice(0, 10);
    const b = [badge(day), badge(`sources ${delta(d.sources[0], d.sources[1])}`),
      badge(`records ${delta(d.records[0], d.records[1])}`),
      badge(`${d.new_sources} never seen before`), badge(`${d.returning_sources} back after a pause`),
      badge(`${d.gone_sources} not seen again`, "dim")];
    if (d.since > d.previous) b.push(badge("memory starts later than the day before: little to compare", "dim"));
    $("changes-badges").replaceChildren(...b);
    const port = ([p, a, bb]) => li(String(p), bb === undefined ? `${a} src` : `${a} ← ${bb}`, () => { $("changes").close(); setField("f-ports", String(p), false); });
    $("changes-new-ports").replaceChildren(...d.new_ports.map(([p, n]) => port([p, n])));
    $("changes-ports-up").replaceChildren(...d.ports.up.map(port));
    $("changes-ports-down").replaceChildren(...d.ports.down.map(port));
    const pat = (p) => li(`${patternTitle(p)}`, p.before ? `${p.sources} ← ${p.before}` : p.sources,
      () => { $("changes").close(); showPattern(p.kind, p.id); });
    $("changes-new-patterns").replaceChildren(...d.new_patterns.map(pat));
    $("changes-patterns").replaceChildren(...d.patterns.map(pat));
    const moves = (m, onClick) => [...m.up, ...m.down].map(([k, a, bb]) => li(String(k), `${a} ← ${bb}`, () => onClick(k), a > bb ? "" : "dim"));
    $("changes-countries").replaceChildren(...moves(d.countries, (k) => { $("changes").close(); setField("f-cc", k, false); }));
    $("changes-networks").replaceChildren(...moves(d.networks, (k) => { $("changes").close(); openNetwork({ asn: String(k).split(" ")[0] }); }));
    for (const id of ["changes-new-ports", "changes-ports-up", "changes-ports-down", "changes-new-patterns", "changes-patterns", "changes-countries", "changes-networks"]) {
      if (!$(id).children.length) $(id).append(li("nothing", ""));
    }
    if (!$("changes").open) $("changes").showModal();
  }
  $("open-changes").addEventListener("click", openChanges);
  $("changes-day").addEventListener("change", openChanges);

  /* ------------------------------------------------------------ highlights */

  function renderHighlights() {
    const min = +$("hl-level").value;
    const out = [];
    for (let i = matching.length - 1; i >= 0 && out.length < 200; i--) {
      if ((matching[i].iv || 0) >= min) out.push(matching[i]);
    }
    $("hl-count").textContent = `${out.length}${out.length === 200 ? "+" : ""} in the window`;
    $("highlights").replaceChildren(...out.map((e) => {
      const item = document.createElement("li");
      item.className = "iv" + e.iv;
      const head = document.createElement("div");
      head.className = "hl-head";
      const dots = Object.assign(document.createElement("span"), { className: "iv iv" + e.iv, textContent: "●".repeat(e.iv) });
      const src = Object.assign(document.createElement("span"), { className: "src " + (e.i ? "listed" : e.rs ? "research" : "unlisted"), textContent: e.ip });
      const meta = Object.assign(document.createElement("span"), { className: "dim", textContent: ` ${timeOf(e._t)} · ${eventPorts(e).join(",") || "-"} · ${e.k}${e.g && e.g.cc ? " · " + e.g.cc : ""}` });
      head.append(dots, " ", src, meta);
      const why = Object.assign(document.createElement("div"), { className: "hl-why", textContent: `${whyIcons(e)} ${whySentence(e)}` });
      item.append(head, why);
      if (e.x) item.append(Object.assign(document.createElement("div"), { className: "hl-x", textContent: e.x }));
      pressable(item, () => openDetail(e));
      return item;
    }));
    if (!out.length) $("highlights").append(Object.assign(document.createElement("li"), { className: "hint", textContent: "Nothing above this level in the window yet." }));
  }
  $("hl-level").addEventListener("change", renderHighlights);
  $("events").addEventListener("mouseenter", () => { listHeld = true; showWhy(null); });
  $("events").addEventListener("mouseleave", () => {
    listHeld = false;
    showWhy(null);
    $("why-bar").classList.remove("has");
    if (listPending) renderList(matching);
  });
  // The keyboard's way through the list: one stop with Tab, then the arrows; Enter opens.
  $("events").addEventListener("focusin", () => { listHeld = true; });
  $("events").addEventListener("focusout", (ev) => {
    if (ev.currentTarget.contains(ev.relatedTarget) || ev.currentTarget.matches(":hover")) return;
    listHeld = false;
    if (listPending) setTimeout(() => { if (!listHeld) renderList(matching); }, 0);
  });
  $("events").addEventListener("keydown", (ev) => {
    const row = ev.target.closest("tr");
    if (!row) return;
    if (ev.key === "Enter") { ev.preventDefault(); row.click(); return; }
    const next = { ArrowDown: row.nextElementSibling, ArrowUp: row.previousElementSibling,
      Home: row.parentElement.firstElementChild, End: row.parentElement.lastElementChild }[ev.key];
    if (!next) return;
    ev.preventDefault();
    row.tabIndex = -1;
    next.tabIndex = 0;
    next.focus();
    next.dispatchEvent(new MouseEvent("mouseenter"));
  });
  $("group-repeats").addEventListener("click", (ev) => {
    groupRepeats = !groupRepeats;
    ev.currentTarget.setAttribute("aria-pressed", String(groupRepeats));
    try { localStorage.setItem("flensburg.group", groupRepeats ? "1" : "0"); } catch (err) { /* none */ }
    renderList(matching);
  });
  $("dim-noise").addEventListener("click", (ev) => {
    dimNoise = !dimNoise;
    ev.currentTarget.setAttribute("aria-pressed", String(dimNoise));
    try { localStorage.setItem("flensburg.dim", dimNoise ? "1" : "0"); } catch (err) { /* none */ }
    renderList(matching);
  });
  try {
    groupRepeats = localStorage.getItem("flensburg.group") === "1";
    dimNoise = localStorage.getItem("flensburg.dim") !== "0";
    $("group-repeats").setAttribute("aria-pressed", String(groupRepeats));
    $("dim-noise").setAttribute("aria-pressed", String(dimNoise));
  } catch (err) { /* defaults */ }

  /* ------------------------------------------------------------ tags */

  const tagInfo = new Map();
  const tagByLabel = new Map();
  let verdictText = {};
  let tagFetch = null;

  fetch("/api/tags").then((r) => r.ok ? r.json() : null).then((d) => { if (d) verdictText = d.verdicts; }).catch(() => {});

  function tagLabel(t) {
    const info = tagInfo.get(t);
    const label = info ? `${info.family}: ${info.name}` : t;
    tagByLabel.set(label, t);
    return label;
  }

  function learnTags(tags) {
    const missing = tags.filter((t) => !tagInfo.has(t));
    if (!missing.length || tagFetch) return;
    tagFetch = fetch("/api/tags?t=" + encodeURIComponent(missing.slice(0, 300).join(",")))
      .then((r) => r.ok ? r.json() : null)
      .then((d) => {
        if (d) {
          for (const [t, info] of Object.entries(d.tags)) tagInfo.set(t, info);
          verdictText = d.verdicts;
          if (!$("tab-tops").hidden) renderTops(matching);
        }
      }).catch(() => {}).finally(() => { tagFetch = null; });
  }

  function tagChips(tags) {
    const box = document.createElement("div");
    box.className = "tag-chips";
    for (const t of tags) {
      const chip = Object.assign(document.createElement("button"), { className: `chip ${t.intent}`, textContent: `${t.family}: ${t.name}${t.n > 1 ? " ×" + t.n : ""}`, title: t.about || t.tag });
      chip.addEventListener("click", () => { $("detail").close(); setField("f-tag", t.tag, false); });
      box.append(chip);
    }
    return box;
  }

  async function loadTagTrends() {
    const d = await anFetch("/api/trends?days=8");
    if (!d) return;
    const head = document.createElement("tr");
    head.append(...["Tag", "Last days", "Today", "Usual"].map((t) => Object.assign(document.createElement("th"), { textContent: t })));
    const rows = d.tags.slice(0, 80).map((t) => {
      const tr = document.createElement("tr");
      if (t.spike) tr.className = "spike";
      const spark = document.createElement("td");
      const max = Math.max(1, ...t.series);
      spark.append(...t.series.map((n, i) => Object.assign(document.createElement("span"), { className: "spark" + (i === t.series.length - 1 ? " today" : ""), title: String(n), style: "" })));
      [...spark.children].forEach((bar, i) => { bar.style.height = `${2 + 16 * t.series[i] / max}px`; });
      tr.append(Object.assign(document.createElement("td"), { textContent: `${t.family}: ${t.name}${t.spike ? "  ▲" : ""}`, title: t.about || t.tag }), spark,
        Object.assign(document.createElement("td"), { textContent: String(t.today) }),
        Object.assign(document.createElement("td"), { textContent: t.new ? "new" : t.baseline === null ? "" : String(t.baseline), title: t.new ? "not seen on the days before: a new tag, not a surge" : "" }));
      pressable(tr, () => { $("analysis").close(); setField("f-tag", t.tag, false); });
      return tr;
    });
    $("an-trend-table").replaceChildren(head, ...rows);
    if (!rows.length) $("an-trend-table").append(Object.assign(document.createElement("tr"), { textContent: "No tags in memory yet." }));
  }

  /* ------------------------------------------------------------- analysis */

  let anView = "campaigns";
  let anGroups = [];

  function anColor(n) {
    if (n.listed && n.listed.length) return "#e5484d";
    if (n.research) return "#8792a0";
    return "#f2c14e";
  }

  async function anFetch(url) {
    $("an-state").textContent = "working…";
    try {
      const r = await fetch(url);
      if (!r.ok) { $("an-state").textContent = await r.text(); return null; }
      $("an-state").textContent = "";
      return await r.json();
    } catch (err) { $("an-state").textContent = "the console did not answer"; return null; }
  }

  async function loadCampaigns() {
    const d = await anFetch(`/api/analysis/campaigns?w=${windowSeconds()}&shared=${$("an-shared").value}`);
    if (!d) return;
    anGroups = d.groups;
    $("an-groups").replaceChildren(...anGroups.map((g, i) => {
      const cc = g.countries.map(([c, v]) => `${c} ${v}`).join(" ");
      const top = g.patterns[0] ? `${KIND_LABELS[g.patterns[0].kind] || g.patterns[0].kind}: ${g.patterns[0].label}` : "";
      return li(`${[`${g.sources} sources`, cc, g.listed ? `${g.listed} listed` : ""].filter(Boolean).join(" · ")}\n${top}`, "", () => drawCampaign(i), g.listed ? "listed" : "");
    }));
    if (!anGroups.length) $("an-groups").append(li(`No group in this window (${d.patterns_used} patterns looked at). Try a longer window or 1 fewer pattern in common… or let the memory grow.`, ""));
    else drawCampaign(0);
  }

  function drawCampaign(i) {
    const g = anGroups[i];
    if (!g) return;
    for (const [j, el] of [...$("an-groups").children].entries()) el.classList.toggle("open", j === i);
    const canvas = $("an-graph");
    const ctx = canvas.getContext("2d");
    const W = canvas.width, H = canvas.height;
    const nodes = g.nodes.map((n, k) => ({ ...n, x: W / 2 + Math.cos(k) * 200 * Math.random(), y: H / 2 + Math.sin(k) * 150 * Math.random(), vx: 0, vy: 0 }));
    const at = new Map(nodes.map((n) => [n.ip, n]));
    const edges = g.edges.map((e) => ({ a: at.get(e.a), b: at.get(e.b), w: e.shared })).filter((e) => e.a && e.b);
    // A small force layout: nodes push each other away, edges pull, gravity keeps the centre.
    const k = Math.sqrt((W * H) / Math.max(1, nodes.length)) * 0.6;
    for (let it = 0; it < 220; it += 1) {
      const temp = 20 * (1 - it / 220) + 0.5;
      for (const a of nodes) { a.dx = (W / 2 - a.x) * 0.01; a.dy = (H / 2 - a.y) * 0.01; }
      for (let p = 0; p < nodes.length; p += 1) {
        for (let q = p + 1; q < nodes.length; q += 1) {
          const a = nodes[p], b = nodes[q];
          let dx = a.x - b.x, dy = a.y - b.y;
          const d2 = dx * dx + dy * dy + 0.01, d = Math.sqrt(d2);
          const f = (k * k) / d2;
          dx = dx / d * f; dy = dy / d * f;
          a.dx += dx; a.dy += dy; b.dx -= dx; b.dy -= dy;
        }
      }
      for (const e of edges) {
        const dx = e.a.x - e.b.x, dy = e.a.y - e.b.y;
        const d = Math.sqrt(dx * dx + dy * dy) + 0.01;
        const f = (d * d) / k * (0.5 + e.w * 0.25) / d;
        e.a.dx -= dx * f; e.a.dy -= dy * f; e.b.dx += dx * f; e.b.dy += dy * f;
      }
      for (const a of nodes) {
        const len = Math.sqrt(a.dx * a.dx + a.dy * a.dy) + 0.01;
        a.x = Math.min(W - 20, Math.max(20, a.x + a.dx / len * Math.min(len, temp)));
        a.y = Math.min(H - 20, Math.max(20, a.y + a.dy / len * Math.min(len, temp)));
      }
    }
    // Fit the drawing to the canvas, keeping a margin for the labels.
    const xs = nodes.map((n) => n.x), ys = nodes.map((n) => n.y);
    const x0 = Math.min(...xs), x1 = Math.max(...xs), y0 = Math.min(...ys), y1 = Math.max(...ys);
    const scale = Math.min((W - 160) / Math.max(1, x1 - x0), (H - 60) / Math.max(1, y1 - y0), 6);
    for (const n of nodes) {
      n.x = W / 2 + (n.x - (x0 + x1) / 2) * scale;
      n.y = H / 2 + (n.y - (y0 + y1) / 2) * scale;
    }
    ctx.clearRect(0, 0, W, H);
    for (const e of edges) {
      ctx.strokeStyle = `rgba(154,165,177,${Math.min(0.9, 0.2 + e.w * 0.15)})`;
      ctx.lineWidth = Math.min(4, e.w * 0.7);
      ctx.beginPath(); ctx.moveTo(e.a.x, e.a.y); ctx.lineTo(e.b.x, e.b.y); ctx.stroke();
    }
    for (const n of nodes) {
      const r = 3 + Math.min(9, Math.log2(1 + n.n));
      ctx.fillStyle = anColor(n);
      ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, Math.PI * 2); ctx.fill();
      n.r = r;
      if (nodes.length <= 40) {
        ctx.fillStyle = "#9aa5b1"; ctx.font = "10px ui-monospace, monospace";
        ctx.fillText(n.ip, n.x + r + 3, n.y + 3);
      }
    }
    canvas.onclick = (ev) => {
      const box = canvas.getBoundingClientRect();
      const x = (ev.clientX - box.left) * W / box.width, y = (ev.clientY - box.top) * H / box.height;
      const hit = nodes.find((n) => (n.x - x) ** 2 + (n.y - y) ** 2 <= (n.r + 4) ** 2);
      if (hit) { $("analysis").close(); openProfile(hit.ip); }
    };
    canvas.onmousemove = (ev) => {
      const box = canvas.getBoundingClientRect();
      const x = (ev.clientX - box.left) * W / box.width, y = (ev.clientY - box.top) * H / box.height;
      const hit = nodes.find((n) => (n.x - x) ** 2 + (n.y - y) ** 2 <= (n.r + 4) ** 2);
      canvas.style.cursor = hit ? "pointer" : "default";
      $("an-graph-note").textContent = hit
        ? `${hit.ip} · ${[hit.research, hit.org, hit.cc].filter(Boolean).join(" · ")} · ${hit.n} records${hit.listed.length ? " · listed: " + hit.listed.join(", ") : ""}`
        : `${g.sources} sources, ${edges.length} links. Red: in IoC lists; grey: research scanners; yellow: the rest. Click a dot for its profile.`;
    };
    canvas.onmousemove({ clientX: -1e6, clientY: -1e6 });
    $("an-group-patterns").replaceChildren(...g.patterns.map((p) =>
      li(`${patternTitle(p)}`, `${p.pairs} links`, () => { $("analysis").close(); showPattern(p.kind, p.id); })));
  }

  async function loadPortMatrix() {
    const d = await anFetch(`/api/analysis/ports?w=${windowSeconds()}&top=30`);
    if (!d) return;
    const canvas = $("an-matrix");
    const ctx = canvas.getContext("2d");
    const n = d.ports.length, pad = 56, cell = Math.floor((canvas.width - pad) / Math.max(1, n));
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.font = "10px ui-monospace, monospace";
    ctx.fillStyle = "#9aa5b1";
    d.ports.forEach((p, i) => {
      ctx.save(); ctx.translate(pad + i * cell + cell / 2 + 3, pad - 4); ctx.rotate(-Math.PI / 2); ctx.fillText(String(p), 0, 0); ctx.restore();
      ctx.fillText(String(p), 2, pad + i * cell + cell / 2 + 3);
    });
    for (let i = 0; i < n; i += 1) {
      for (let j = 0; j < n; j += 1) {
        const share = d.matrix[i][i] ? d.matrix[i][j] / d.matrix[i][i] : 0;
        ctx.fillStyle = i === j ? "#323a43" : `rgba(242,193,78,${Math.min(1, share)})`;
        ctx.fillRect(pad + j * cell, pad + i * cell, cell - 1, cell - 1);
      }
    }
    canvas.onmousemove = (ev) => {
      const box = canvas.getBoundingClientRect();
      const x = (ev.clientX - box.left) * canvas.width / box.width - pad, y = (ev.clientY - box.top) * canvas.height / box.height - pad;
      const i = Math.floor(y / cell), j = Math.floor(x / cell);
      if (i < 0 || j < 0 || i >= n || j >= n) { $("an-matrix-note").textContent = `${d.sources} sources in the window.`; return; }
      const both = d.matrix[i][j];
      $("an-matrix-note").textContent = `${both} sources touched both ${d.ports[i]} and ${d.ports[j]}: ${Math.round(100 * both / Math.max(1, d.matrix[i][i]))}% of those on ${d.ports[i]}, ${Math.round(100 * both / Math.max(1, d.matrix[j][j]))}% of those on ${d.ports[j]}.`;
    };
    canvas.onclick = (ev) => {
      const box = canvas.getBoundingClientRect();
      const x = (ev.clientX - box.left) * canvas.width / box.width - pad, y = (ev.clientY - box.top) * canvas.height / box.height - pad;
      const i = Math.floor(y / cell), j = Math.floor(x / cell);
      if (i >= 0 && j >= 0 && i < n && j < n) { $("analysis").close(); setField("f-ports", `${d.ports[i]}, ${d.ports[j]}`, false); }
    };
    $("an-matrix-note").textContent = `${d.sources} sources in the window, ${d.narrow_sources} of them touched 2 to ${d.max_ports} ports.`;
    $("an-together").replaceChildren(...d.together.map((t) =>
      li(`${t.a} + ${t.b}`, `${t.sources} src · ×${t.lift}`, () => { $("analysis").close(); setField("f-ports", `${t.a}, ${t.b}`, false); })));
    if (!d.together.length) $("an-together").append(li("no pair stands out yet", ""));
  }

  async function loadRhythm() {
    const kind = $("an-rkey").value;
    $("an-rval").hidden = kind === "*";
    let key = "*";
    if (kind !== "*") {
      const v = $("an-rval").value.trim();
      if (!v) { $("an-rhythm-note").textContent = kind === "cc" ? "Type a country code, such as CN." : "Type an AS number, such as 4134."; return; }
      key = kind === "cc" ? `cc:${v.toUpperCase()}` : `as:${v.replace(/^as/i, "")}`;
    }
    const d = await anFetch(`/api/analysis/rhythm?key=${encodeURIComponent(key)}&days=${$("an-rdays").value}`);
    if (!d) return;
    const grid = d[$("an-rwhat").value];
    const canvas = $("an-rhythm-grid");
    const ctx = canvas.getContext("2d");
    const padL = 40, padT = 18, cw = Math.floor((canvas.width - padL) / 24), ch = Math.floor((canvas.height - padT) / 7);
    const max = Math.max(1, ...grid.flat());
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.font = "10px ui-monospace, monospace";
    ctx.fillStyle = "#9aa5b1";
    ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].forEach((day, i) => ctx.fillText(day, 4, padT + i * ch + ch / 2 + 3));
    for (let h = 0; h < 24; h += 3) ctx.fillText(String(h).padStart(2, "0"), padL + h * cw + 2, 12);
    for (let i = 0; i < 7; i += 1) {
      for (let h = 0; h < 24; h += 1) {
        ctx.fillStyle = `rgba(242,193,78,${0.05 + 0.95 * grid[i][h] / max})`;
        ctx.fillRect(padL + h * cw, padT + i * ch, cw - 2, ch - 2);
      }
    }
    const weekday = grid.slice(0, 5).flat().reduce((a, b) => a + b, 0) / 5;
    const weekend = grid.slice(5).flat().reduce((a, b) => a + b, 0) / 2;
    const office = grid.slice(0, 5).map((r) => r.slice(7, 18).reduce((a, b) => a + b, 0)).reduce((a, b) => a + b, 0);
    const all = grid.slice(0, 5).flat().reduce((a, b) => a + b, 0) || 1;
    let reading = "";
    if (d.days < 7) reading = `Only ${d.days} days in memory: the pattern will mean more after a week or two.`;
    else if (weekday > 1.5 * weekend && office / all > 0.6) reading = "Mostly weekday office hours (UTC 07–18): looks like people at work rather than bots.";
    else if (weekday > 1.5 * weekend) reading = "Busier on weekdays than at weekends.";
    else reading = "Spread across the week and the day: the usual signature of automated scanning.";
    $("an-rhythm-note").textContent = `${d.total.toLocaleString()} records over ${d.days} days. ${reading}`;
  }

  async function loadUndeclared() {
    const d = await anFetch(`/api/analysis/scanners?w=${windowSeconds()}`);
    if (!d) return;
    $("an-undeclared").replaceChildren(...d.sources.map((s) => {
      const item = li(`${s.ip}  ${[s.org, s.cc].filter(Boolean).join(" · ")}${s.attacks ? " · also attacks" : ""}${s.listed.length ? " · listed" : ""}`,
        `${s.ports} ports · ${Math.round(s.syn_share * 100)}% syn`, () => { $("analysis").close(); openProfile(s.ip); }, s.attacks ? "listed" : "");
      const rdns = Object.assign(document.createElement("button"), { className: "btn small", textContent: "rDNS" });
      rdns.addEventListener("click", async (ev) => {
        ev.stopPropagation();
        rdns.disabled = true;
        const r = await fetch("/api/rdns/" + encodeURIComponent(s.ip));
        const x = r.ok ? await r.json() : null;
        rdns.textContent = x && x.name ? x.name + (x.confirmed ? " ✓" : "") : (r.ok ? "no name" : "lookup failed");
      });
      item.append(rdns);
      return item;
    }));
    if (!d.sources.length) $("an-undeclared").append(li(`nothing with ${d.min_ports} ports or more in this window`, ""));
    $("an-undeclared-nets").replaceChildren(...d.networks.map(([net, n, ips]) =>
      li(`${net} · ${ips.join(", ")}${n > ips.length ? "…" : ""}`, n, () => { $("analysis").close(); openNetwork({ asn: net.split(" ")[0] }); })));
    if (!d.networks.length) $("an-undeclared-nets").append(li("none", ""));
  }

  async function loadExploitTimeline() {
    const d = await anFetch("/api/analysis/exploits");
    if (!d) return;
    const head = document.createElement("tr");
    head.append(...["Exploit", "First here", "Sources", "CVE", "In KEV since", "Days after KEV", "EPSS"].map((t) => Object.assign(document.createElement("th"), { textContent: t })));
    const rows = d.exploits.flatMap((x) => (x.cves.length ? x.cves : [{ id: "", kev_added: null, days_after_kev: null }]).map((c, i) => {
      const tr = document.createElement("tr");
      const first = new Date(x.first_here * 1000).toISOString().slice(0, 10);
      const before = d.memory_since && x.first_here - d.memory_since < 86400 ? " (memory start)" : "";
      const cells = [i ? "" : x.name, i ? "" : first + before, i ? "" : x.sources, c.id, c.kev_added || "", c.days_after_kev === null || c.days_after_kev === undefined ? "" : c.days_after_kev.toLocaleString(),
        c.epss ? `${(c.epss.epss * 100).toFixed(1)}% (pct ${Math.round(c.epss.percentile * 100)})` : ""];
      tr.append(...cells.map((v) => Object.assign(document.createElement("td"), { textContent: String(v) })));
      if (c.id) {
        const a = Object.assign(document.createElement("a"), { href: `https://nvd.nist.gov/vuln/detail/${c.id}`, target: "_blank", rel: "noopener noreferrer", textContent: c.id });
        a.addEventListener("click", (ev) => ev.stopPropagation());
        tr.children[3].replaceChildren(a);
      }
      pressable(tr, () => { $("analysis").close(); $("f-exploit").value = x.id; filtersChanged(); });
      return tr;
    }));
    $("an-exploit-table").replaceChildren(head, ...rows);
    if (!rows.length) $("an-exploit-table").append(Object.assign(document.createElement("tr"), { textContent: "No known exploit seen yet." }));
  }

  const AN_LOADERS = { campaigns: loadCampaigns, ports: loadPortMatrix, rhythm: loadRhythm, scanners: loadUndeclared, exploits: loadExploitTimeline, trends: loadTagTrends };
  function showAnalysis(view) {
    anView = view;
    for (const b of document.querySelectorAll("#analysis [data-view]")) b.setAttribute("aria-pressed", String(b.dataset.view === view));
    for (const s of document.querySelectorAll("#analysis .an-view")) s.hidden = s.id !== "an-" + view;
    AN_LOADERS[view]();
  }
  for (const b of document.querySelectorAll("#analysis [data-view]")) b.addEventListener("click", () => showAnalysis(b.dataset.view));
  $("open-analysis").addEventListener("click", () => { if (!$("analysis").open) $("analysis").showModal(); showAnalysis(anView); });
  $("an-shared").addEventListener("change", loadCampaigns);
  for (const id of ["an-rkey", "an-rdays", "an-rwhat"]) $(id).addEventListener("change", loadRhythm);
  $("an-rval").addEventListener("change", loadRhythm);

  /* -------------------------------------------------------------- practice */

  let practice = null;
  let prTab = "cases";

  async function loadPractice() {
    try {
      const r = await fetch("/api/practice");
      if (!r.ok) { $("open-practice").hidden = true; return; }
      practice = await r.json();
    } catch (err) { return; }
    $("open-practice").hidden = false;
    const open = practice.open.length;
    $("practice-count").hidden = !open;
    $("practice-count").textContent = open;
    if ($("practice").open) renderPractice();
  }

  function showPracticeTab(name) {
    prTab = name;
    for (const b of document.querySelectorAll("[data-prtab]")) b.setAttribute("aria-selected", String(b.dataset.prtab === name));
    for (const div of document.querySelectorAll("#practice .prtab")) div.hidden = div.id !== "prtab-" + name;
  }
  for (const b of document.querySelectorAll("[data-prtab]")) b.addEventListener("click", () => showPracticeTab(b.dataset.prtab));

  function el(tag, cls, text) {
    const x = document.createElement(tag);
    if (cls) x.className = cls;
    if (text !== undefined) x.textContent = text;
    return x;
  }

  function renderPractice() {
    const p = practice;
    if (!p) return;
    const stats = $("pr-stats");
    const progress = el("span", "pr-progress");
    if (p.next) {
      const bar = el("span", "bar");
      const prev = [0, 100, 400, 1000, 2500].filter((x) => x <= p.points).pop();
      bar.style.width = `${Math.round((p.points - prev) / (p.next.points - prev) * 100)}%`;
      progress.append(bar);
      progress.title = `${p.next.points - p.points} points to ${p.next.rank}`;
    }
    stats.replaceChildren(
      el("b", "pr-rank", p.rank), progress, el("span", "", `${p.points} points`),
      el("span", "", p.streak ? `🔥 ${p.streak}-day streak` : "no streak yet"),
      el("span", "", `${p.cases_solved} case${p.cases_solved === 1 ? "" : "s"}${p.accuracy !== null ? ` · ${Math.round(p.accuracy * 100)}% right` : ""}`),
      el("span", "", `${p.missions_done} mission${p.missions_done === 1 ? "" : "s"}`),
      el("span", "", p.predictions.settled ? `predictions ${p.predictions.right}/${p.predictions.settled}` : "no predictions settled yet"));
    $("pr-n-cases").textContent = p.open.length || "";
    const todo = p.missions.filter((m) => !m.done).length;
    $("pr-n-missions").textContent = todo || "";
    $("pr-open").replaceChildren(...p.open.map((c) => {
      const item = li(`${timeOf(c.t * 1000)} · ${c.ip} · ${c.event.k}${c.event.dp ? " :" + c.event.dp : ""}`, c.event.g && c.event.g.cc || "", () => openCase(c.id));
      return item;
    }));
    $("pr-open-hint").hidden = p.open.length > 0;
    $("pr-recent").replaceChildren(...p.recent.map((c) => {
      const pred = c.predict ? (c.outcome ? (c.predict === c.outcome ? " · prediction ✓" : " · prediction ✗") : " · prediction pending") : "";
      return li(`${c.ip}${pred}`, `${c.score}/${c.max}`, () => openCase(c.id));
    }));
    renderMissions(p.missions);
    renderLogbook(p.logbook, p.species);
  }

  function evidenceKv(ev) {
    const g = ev.g || {};
    const d = ev.d || {};
    const rows = [
      ["When", new Date(ev.t * 1000).toLocaleString([], { hour12: false })],
      ["Record", `${ev.k}${ev.dp ? " on port " + ev.dp : ""}${ev.p ? " (" + ev.p + ")" : ""}`],
      ["From", [g.country || g.cc, g.asn ? `AS${g.asn} ${g.org || ""}` : ""].filter(Boolean).join(" · ")],
      ["Detail", ev.x || ""],
    ];
    if (d.method || d.path) rows.push(["Request", `${d.method || ""} ${d.path || ""}`.trim()]);
    if (d.logins && d.logins.length) rows.push(["Logins", d.logins.map(([u, pw]) => credLabel(u, pw)).join(", ")]);
    if (d.duration_s) rows.push(["Held", `${d.duration_s} s`]);
    return rows.filter(([, v]) => v);
  }

  async function openCase(id) {
    const box = $("pr-case");
    box.replaceChildren(el("p", "hint", "Loading…"));
    const r = await fetch(`/api/practice/cases/${id}`);
    if (!r.ok) { box.replaceChildren(el("p", "hint", await r.text())); return; }
    renderCase(await r.json());
  }

  function renderCase(c) {
    const box = $("pr-case");
    const head = el("div", "case-head");
    const title = el("h3", "", `Case #${c.id} · ${c.ip}`);
    const inv = el("button", "btn small", "Investigate the source");
    inv.type = "button";
    inv.addEventListener("click", () => { $("practice").close(); openProfile(c.ip); });
    head.append(title, inv);
    const kv = el("dl", "kv");
    fillKv(kv, evidenceKv(c.event));
    box.replaceChildren(head, kv);
    const d = c.event.d || {};
    if (d.commands && d.commands.length) {
      box.append(el("pre", "shell-log", d.commands.map((x) => "# " + x).join("\n")));
    }
    if (d.downloads && d.downloads.length) box.append(el("p", "hint", `Asked to download from: ${d.downloads.join(", ")} (nothing was fetched).`));
    const form = el("form", "case-form");
    for (const q of c.questions) {
      const fs = el("fieldset", "q");
      fs.append(el("legend", "", q.prompt));
      for (const opt of q.options) {
        const lab = el("label", "opt");
        const input = Object.assign(document.createElement("input"), { type: "radio", name: q.id, value: opt });
        if (c.status === "solved") {
          input.disabled = true;
          input.checked = q.given === opt;
          if (opt === q.answer) lab.classList.add("right");
          else if (q.given === opt) lab.classList.add("wrong");
        }
        lab.append(input, " ", opt);
        fs.append(lab);
      }
      if (c.status === "solved") {
        fs.append(el("p", "explain " + (q.given === q.answer ? "right" : "wrong"), `${q.given === q.answer ? "✓" : "✗"} ${q.explain}`));
      }
      form.append(fs);
    }
    const pfs = el("fieldset", "q");
    pfs.append(el("legend", "", "Prediction: will it come back on another day within a week?"));
    for (const [v, label] of [["", "No guess"], ["back", "It will come back"], ["gone", "It will not"]]) {
      const lab = el("label", "opt");
      const input = Object.assign(document.createElement("input"), { type: "radio", name: "predict", value: v });
      if (c.status === "solved") { input.disabled = true; input.checked = (c.predict || "") === v; } else input.checked = v === "";
      lab.append(input, " ", label);
      pfs.append(lab);
    }
    if (c.status === "solved" && c.predict) {
      pfs.append(el("p", "explain", c.outcome ? `It ${c.outcome === "back" ? "came back" : "did not come back"}: ${c.predict === c.outcome ? "right" : "wrong"}.` : "Settled from the long memory a day after, at most a week."));
    }
    form.append(pfs);
    if (c.status === "open") {
      const submit = el("button", "btn", "Check my answers");
      submit.type = "submit";
      const skip = el("button", "btn", "Skip");
      skip.type = "button";
      skip.addEventListener("click", async () => {
        await fetch(`/api/practice/cases/${c.id}/skip`, { method: "POST", headers: HEADERS, body: "{}" });
        $("pr-case").replaceChildren(el("p", "hint", "Skipped."));
        loadPractice();
      });
      const msg = el("span", "hint");
      form.append(submit, " ", skip, " ", msg);
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const answers = {};
        for (const q of c.questions) {
          const v = form.querySelector(`input[name="${q.id}"]:checked`);
          if (!v) { msg.textContent = "Answer every question first."; return; }
          answers[q.id] = v.value;
        }
        const pv = form.querySelector('input[name="predict"]:checked');
        const r = await fetch(`/api/practice/cases/${c.id}`, { method: "POST", headers: HEADERS, body: JSON.stringify({ answers, predict: pv && pv.value ? pv.value : null }) });
        if (!r.ok) { msg.textContent = await r.text(); return; }
        const solved = await r.json();
        renderCase(solved);
        loadPractice();
      });
    } else if (c.status === "solved") {
      form.append(el("p", "case-score", `${c.score} of ${c.max} points`));
    } else {
      form.append(el("p", "hint", `This case is ${c.status}.`));
    }
    box.append(form);
  }

  function renderMissions(missions) {
    $("pr-missions").replaceChildren(...missions.map((m) => {
      const item = el("li", m.done ? "done" : "");
      item.append(el("b", "", (m.done ? "✓ " : "") + m.title));
      const meta = el("p", "hint", m.done ? `Done with ${m.ip}.` : `${m.qualified} source${m.qualified === 1 ? "" : "s"} qualified so far today.`);
      item.append(meta);
      if (!m.done) {
        const hint = el("button", "link", "Hint");
        hint.type = "button";
        hint.addEventListener("click", () => { hint.replaceWith(el("span", "hint", m.hint)); });
        const form = el("form", "mission-form");
        const input = Object.assign(document.createElement("input"), { placeholder: "address of the source", spellcheck: false });
        const go = el("button", "btn small", "Check");
        const msg = el("span", "hint");
        form.append(input, " ", go, " ", msg);
        form.addEventListener("submit", async (ev) => {
          ev.preventDefault();
          const r = await fetch(`/api/practice/missions/${m.id}`, { method: "POST", headers: HEADERS, body: JSON.stringify({ ip: input.value.trim() }) });
          if (!r.ok) { msg.textContent = await r.text(); return; }
          const res = await r.json();
          msg.textContent = res.ok ? "Right!" : "Not that one: it did not qualify today.";
          if (res.ok) loadPractice();
        });
        item.append(hint, form);
      }
      return item;
    }));
  }

  function renderLogbook(days, species) {
    const sp = $("pr-species");
    sp.hidden = !species;
    if (species) {
      sp.replaceChildren(el("h3", "", "Species of the week"), el("b", "", species.name),
        el("span", "dim", ` · ${species.family} · ${species.sources} source-days this week`),
        el("p", "", species.about || ""));
      const filter = el("button", "btn small", "Show its records");
      filter.addEventListener("click", () => { $("practice").close(); setField("f-tag", species.tag, false); });
      sp.append(filter);
    }
    $("pr-logbook").replaceChildren(...days.map((d) => {
      const item = el("li", "");
      const date = new Date(d.day * 1000).toLocaleDateString([], { weekday: "short", day: "numeric", month: "short", timeZone: "UTC" });
      item.append(el("h4", "", date));
      item.append(el("p", "", `${(d.records || 0).toLocaleString()} records · ${(d.sources || 0).toLocaleString()} sources · ${d.countries || 0} countries · ${d.cases} case${d.cases === 1 ? "" : "s"} (${d.points} points) · ${d.missions} mission${d.missions === 1 ? "" : "s"}`));
      const facts = el("ul", "facts");
      const ipLink = (ip) => { const b = el("button", "link", ip); b.type = "button"; b.addEventListener("click", () => { $("practice").close(); openProfile(ip); }); return b; };
      if (d.best) {
        const x = el("li", "");
        x.append("Best catch: ", ipLink(d.best.ip), ` ${"●".repeat(d.best.iv)} ${d.best.why.map(whyText).join(" · ")}`);
        facts.append(x);
      }
      if (d.tarpit) { const x = el("li", ""); x.append("Longest in the tarpit: ", ipLink(d.tarpit.ip), ` ${fmtHeld(Math.round(d.tarpit.s))}`); facts.append(x); }
      if (d.shell) { const x = el("li", ""); x.append("Longest shell session: ", ipLink(d.shell.ip), ` ${d.shell.commands} commands`); facts.append(x); }
      item.append(facts);
      if (d.new && d.new.length) {
        const chips = el("div", "tag-chips");
        for (const n of d.new) chips.append(el("span", "chip", `${n.kind}: ${n.name}`));
        item.append(el("p", "hint", "Heard for the first time ever:"), chips);
      }
      return item;
    }));
  }

  $("open-practice").addEventListener("click", () => {
    if (!$("practice").open) $("practice").showModal();
    showPracticeTab(prTab);
    renderPractice();
    loadPractice();
  });
  loadPractice();
  setInterval(loadPractice, 60000);

  /* ---------------------------------------------------------------- query */

  let sqlSchema = null;
  async function openSql() {
    if (!sqlSchema) {
      const r = await fetch("/api/sql/schema");
      if (!r.ok) { toast({ type: "info", title: "Query", detail: await r.text() }); return; }
      sqlSchema = await r.json();
      $("sql-examples").append(...sqlSchema.examples.map((x, i) => Object.assign(document.createElement("option"), { value: String(i), textContent: x.title })));
      $("sql-schema").replaceChildren(...sqlSchema.tables.map((t) => {
        const item = document.createElement("li");
        const name = document.createElement("code");
        name.textContent = t.name;
        name.title = t.type;
        const cols = document.createElement("small");
        cols.textContent = t.columns.join(", ");
        item.append(name, " ", cols);
        pressable(item, () => insertSql(t.name));
        return item;
      }));
      try { $("sql-text").value = localStorage.getItem("flensburg.sql") || ""; } catch (err) { /* no storage */ }
    }
    if (!$("sql").open) $("sql").showModal();
    $("sql-text").focus();
  }

  function insertSql(text) {
    const ta = $("sql-text");
    const at = ta.selectionStart ?? ta.value.length;
    ta.value = ta.value.slice(0, at) + text + ta.value.slice(ta.selectionEnd ?? at);
    ta.focus();
  }

  async function runSql() {
    const query = $("sql-text").value;
    try { localStorage.setItem("flensburg.sql", query); } catch (err) { /* no storage */ }
    $("sql-state").textContent = "running…";
    $("sql-run").disabled = true;
    let d;
    try {
      const r = await fetch("/api/sql", { method: "POST", headers: { "Content-Type": "application/json", "X-Requested-With": "flensburg" }, body: JSON.stringify({ query }) });
      const text = await r.text();
      try { d = JSON.parse(text); } catch (err) { d = { error: text }; }
    } catch (err) { d = { error: "the console did not answer" }; }
    $("sql-run").disabled = false;
    const table = $("sql-result");
    if (d.error) {
      $("sql-state").textContent = d.error;
      $("sql-state").className = "hint bad";
      table.replaceChildren();
      return;
    }
    $("sql-state").className = "hint";
    $("sql-state").textContent = `${d.rows.length}${d.more ? "+" : ""} rows in ${d.ms} ms${d.more ? " (first 1000 shown)" : ""}`;
    const head = document.createElement("tr");
    head.append(...d.columns.map((c) => Object.assign(document.createElement("th"), { textContent: c })));
    const ipCol = d.columns.findIndex((c) => c.toLowerCase() === "ip");
    const body = d.rows.map((row) => {
      const tr = document.createElement("tr");
      row.forEach((v, i) => {
        const cell = document.createElement("td");
        cell.textContent = v === null ? "" : String(v);
        if (v === null) cell.className = "dim";
        if (i === ipCol && v) {
          cell.className = "link";
          cell.addEventListener("click", () => { $("sql").close(); openProfile(String(v)); });
        }
        tr.append(cell);
      });
      return tr;
    });
    table.replaceChildren(Object.assign(document.createElement("thead"), {}), document.createElement("tbody"));
    table.tHead.append(head);
    table.tBodies[0].append(...body);
  }

  $("open-sql").addEventListener("click", openSql);
  $("sql-run").addEventListener("click", runSql);
  $("sql-text").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && (ev.ctrlKey || ev.metaKey)) { ev.preventDefault(); runSql(); }
  });
  $("sql-examples").addEventListener("change", (ev) => {
    const x = sqlSchema && sqlSchema.examples[+ev.target.value];
    if (x) { $("sql-text").value = x.query; runSql(); }
    ev.target.value = "";
  });

  /* ------------------------------------------------------------- patterns */

  const KIND_LABELS = { tcp: "TCP", http: "HTTP client", tls: "TLS (JA4)", client: "Client says", commands: "Commands", variant: "Bot variant", marker: "Check marker", multi: "Multi-protocol", exploit: "Exploit", host: "Points to", cred: "Login", wordlist: "Wordlist", payload: "Payload", decoy: "Decoy", ports: "Port set", dropper: "Dropper", cohort: "Started together" };
  // "Password: 1234", not "Login: password: 1234", for services that ask for no user name.
  const patternTitle = (p) => p.kind === "cred" && p.label.startsWith("password: ")
    ? "P" + p.label.slice(1) : p.kind === "cred" && p.label.startsWith("VNC password: ") ? p.label : `${KIND_LABELS[p.kind] || p.kind}: ${p.label}`;
  let patternKind = "tcp";
  let patternSort = "size";
  let openPattern = null;

  function windowSeconds() {
    const w = +$("f-window").value;
    return w || 86400;
  }

  async function loadPatterns() {
    const list = $("patterns");
    const curious = patternSort === "curious";
    let rows;
    try {
      const url = curious ? `/api/curiosities?w=${windowSeconds()}`
        : `/api/patterns?kind=${patternKind}&w=${windowSeconds()}&sort=${patternSort}`;
      const r = await fetch(url);
      if (!r.ok) { $("patterns-hint").textContent = await r.text(); list.replaceChildren(); return; }
      rows = await r.json();
    } catch (err) { return; }
    if (curious) {
      $("patterns-hint").textContent = rows.length
        ? "Never seen before this window, and no more than three sources: exploits, download servers, payloads, TLS and HTTP clients, wordlists, decoy actions. Rarest first."
        : "Nothing new and rare in this window. The longer the memory, the more this list means.";
      for (const row of rows) row.label_tag = KIND_LABELS[row.kind] || row.kind;
    } else {
      $("patterns-hint").textContent = rows.length
        ? `${rows.length} patterns shared by two sources or more, ${$("f-window").selectedOptions[0].text.toLowerCase()}.`
        : "No pattern shared by two sources yet in this window.";
    }
    list.replaceChildren(...rows.map((row) => {
      const item = document.createElement("li");
      item.className = "pattern" + (row.listed ? " has-listed" : "");
      const head = document.createElement("div");
      head.className = "pattern-head";
      const label = document.createElement("span");
      label.className = "label";
      label.textContent = row.label;
      if (row.new) label.prepend(badge("new", "new"), " ");
      if (row.label_tag) label.append(" ", Object.assign(document.createElement("span"), { className: "tag", textContent: row.label_tag }));
      const n = document.createElement("span");
      n.className = "n";
      n.textContent = `${row.sources} src`;
      head.append(label, n);
      const meta = document.createElement("div");
      meta.className = "meta";
      const cc = row.countries.map(([c, v]) => `${c} ${v}`).join(" · ");
      const extra = [row.listed ? `${row.listed} listed` : "", row.research ? `${row.research} research` : "",
                     row.antennas > 1 ? `${row.antennas} antennas` : ""].filter(Boolean).join(" · ");
      meta.textContent = [`${row.records.toLocaleString()} records`, cc, extra].filter(Boolean).join(" · ");
      item.append(head, meta);
      pressable(item, () => {
        if (curious && row.ips.length === 1) openProfile(row.ips[0]);
        else showPattern(row.kind, row.id);
      });
      if (openPattern === row.id) item.classList.add("open");
      return item;
    }));
  }

  async function showPattern(kind, id) {
    patternKind = kind;
    if ($("pattern-kind").querySelector(`option[value="${kind}"]`)) $("pattern-kind").value = kind;
    if (patternSort === "curious") setPatternSort("size");  // that list mixes all kinds
    selectTab("patterns");
    openPattern = id;
    await loadPatterns();
    const r = await fetch(`/api/patterns/${id}?w=${windowSeconds()}`);
    if (!r.ok) return;
    const p = await r.json();
    const item = [...$("patterns").children].find((x) => x.classList.contains("open"));
    const host = item || $("patterns");
    const box = document.createElement("div");
    box.className = "pattern-detail";
    const nets = p.networks.map(([k, v]) => `${k} ${v}`).join(" · ");
    const info = document.createElement("p");
    info.className = "meta";
    info.textContent = `first ${new Date(p.first * 1000).toLocaleString([], { hour12: false })}, last ${new Date(p.last * 1000).toLocaleString([], { hour12: false })}${nets ? " · " + nets : ""}`;
    const actions = document.createElement("div");
    actions.className = "detail-actions";
    const focus = document.createElement("button");
    focus.className = "btn";
    focus.textContent = `Show these ${p.members.length} sources`;
    focus.addEventListener("click", (ev) => {
      ev.stopPropagation();
      $("f-src").value = p.members.slice(0, 500).map((m) => m.ip).join(", ");
      filtersChanged();
    });
    actions.append(focus);
    const members = document.createElement("ol");
    members.className = "tops";
    members.replaceChildren(...p.members.slice(0, 40).map((m) =>
      li(`${m.ip} ${m.cc || ""}${m.listed.length ? " · listed" : ""}${m.research ? " · " + m.research : ""}${m.days > 1 ? ` · ${m.days} days` : ""}${labelOf(m.ip) ? " · " + labelOf(m.ip) : ""}`, m.n,
         (ev) => { ev.stopPropagation(); openProfile(m.ip); }, m.listed.length ? "listed" : "")));
    if (p.activity && p.activity.length) {
      const canvas = document.createElement("canvas");
      canvas.className = "pattern-activity";
      canvas.height = 40;
      box.append(Object.assign(document.createElement("p"), { className: "meta", textContent: "Records in ten-minute steps" }), canvas);
      requestAnimationFrame(() => drawActivity(canvas, p.activity, p.bucket_s));
    }
    const copy = document.createElement("button");
    copy.className = "btn";
    copy.textContent = "Copy address list URL";
    copy.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      let url = `${location.origin}/api/export/ips.txt?pattern=${id}&w=${windowSeconds()}`;
      if (state.status && state.status.export_token) url += "&token=YOUR-TOKEN";
      try { await navigator.clipboard.writeText(url); toast({ type: "info", title: "Address list URL copied", detail: url }); }
      catch (err) { toast({ type: "info", title: "Address list URL", detail: url }); }
    });
    actions.append(copy);
    const pin = document.createElement("button");
    pin.className = "btn";
    pin.textContent = state.pinnedPattern === id ? "Pinned" : "Pin to compare";
    pin.addEventListener("click", (ev) => { ev.stopPropagation(); state.pinnedPattern = id; pin.textContent = "Pinned"; });
    actions.append(pin);
    if (state.pinnedPattern && state.pinnedPattern !== id) {
      const cmp = document.createElement("button");
      cmp.className = "btn";
      cmp.textContent = "Compare with pinned";
      cmp.addEventListener("click", (ev) => { ev.stopPropagation(); comparePatterns(state.pinnedPattern, id); });
      actions.append(cmp);
    }
    const timing = document.createElement("button");
    timing.className = "btn";
    timing.textContent = "Timing of members";
    timing.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const r = await fetch(`/api/patterns/${id}/timing?w=${windowSeconds()}`);
      if (!r.ok) return;
      const t = await r.json();
      const holder = document.createElement("div");
      const note = Object.assign(document.createElement("p"), { className: "meta" });
      note.textContent = `${t.members.length} busiest members, one row each, a tick per record. ${t.shape ? "They " + t.shape + "." : ""}`;
      const canvas = Object.assign(document.createElement("canvas"), { className: "timing" });
      holder.append(note, canvas);
      timing.remove();
      actions.after(holder);
      requestAnimationFrame(() => drawTiming(canvas, t));
    });
    actions.append(timing);
    const hist = p.history;
    if (hist && hist.days.length) {
      box.append(Object.assign(document.createElement("p"), { className: "meta", textContent: "Sources per day" }));
      const days = document.createElement("div");
      days.className = "days";
      drawDays(days, hist.days, hist.since, null);
      const note = document.createElement("p");
      note.className = "meta";
      note.textContent = `Seen on ${hist.days.length} day${hist.days.length > 1 ? "s" : ""}` +
        (hist.first_seen ? `, first ever ${new Date(hist.first_seen * 1000).toLocaleString([], { hour12: false })}` : "") + ".";
      box.append(days, note);
    }
    const form = document.createElement("form");
    form.className = "note-form";
    const n = state.notes["pattern:" + id] || { label: "", note: "" };
    const lab = Object.assign(document.createElement("input"), { maxLength: 40, value: n.label, placeholder: "label for this pattern" });
    const txt = Object.assign(document.createElement("textarea"), { rows: 2, maxLength: 4000, value: n.note, placeholder: "Your note" });
    const save = Object.assign(document.createElement("button"), { className: "btn", type: "submit", textContent: "Save note" });
    const st = Object.assign(document.createElement("span"), { className: "hint" });
    form.append(lab, txt, save, st);
    form.addEventListener("submit", (ev) => { ev.preventDefault(); saveNote("pattern:" + id, lab.value.trim(), txt.value, st); });
    box.append(info, actions, form, members);
    box.addEventListener("click", (ev) => ev.stopPropagation());
    host.append(box);
    if (item) item.scrollIntoView({ block: "nearest" });
  }

  function drawActivity(canvas, activity, step) {
    canvas.width = Math.max(200, canvas.clientWidth);
    const ctx = canvas.getContext("2d");
    const w = canvas.width, h = canvas.height;
    ctx.fillStyle = "#14181c";
    ctx.fillRect(0, 0, w, h);
    const end = Math.floor(Date.now() / 1000 / step) * step;
    const start = Math.min(activity[0][0], end - 6 * step);
    const slots = Math.max(1, (end - start) / step + 1);
    let max = 1;
    for (const [, n] of activity) max = Math.max(max, n);
    const bw = w / slots;
    ctx.fillStyle = COLORS.unlisted;
    for (const [t, n] of activity) {
      const x = (t - start) / step * bw;
      const bh = Math.max(2, n / max * (h - 4));
      ctx.fillRect(x, h - bh, Math.max(1, bw - 1), bh);
    }
  }

  $("pattern-kind").addEventListener("change", (ev) => {
    patternKind = ev.target.value;
    openPattern = null;
    loadPatterns();
  });
  function setPatternSort(sort) {
    patternSort = sort;
    for (const x of document.querySelectorAll(".seg button[data-sort]")) x.setAttribute("aria-pressed", String(x.dataset.sort === sort));
    $("pattern-kind").disabled = sort === "curious";
  }
  for (const b of document.querySelectorAll(".seg button[data-sort]")) {
    b.addEventListener("click", () => {
      setPatternSort(b.dataset.sort);
      openPattern = null;
      loadPatterns();
    });
  }
  setInterval(() => { if (!$("tab-patterns").hidden && !openPattern && !state.paused) loadPatterns(); }, 30000);

  $("detail-only").addEventListener("click", () => { setField("f-src", detailEvent.ip, false); $("detail").close(); });
  $("detail-never").addEventListener("click", () => { setField("f-nosrc", detailEvent.ip, true); $("detail").close(); });

  /* ------------------------------------------------------ rebuild / update */

  let matching = [];

  function perSource(f) { return f.multi || f.single || f.minn || f.maxn || f.verdict || f.tag; }

  // The same rules as the server (tags.verdict): a declared scanner is benign, or suspicious
  // when it did something aggressive; anything else aggressive is malicious.
  const AGGRESSIVE = (t) => t.startsWith("exploit:") || t.startsWith("family:") || t.startsWith("technique:") || t === "activity:login" || t === "activity:dropper" || t === "activity:shell";
  function verdictOf(tags) {
    const aggressive = [...tags].some(AGGRESSIVE);
    if ([...tags].some((t) => t.startsWith("actor:"))) return aggressive ? "suspicious" : "benign";
    return aggressive ? "malicious" : "unknown";
  }

  function tagsByAll(f, now) {
    const out = new Map();
    for (const e of state.events) {
      if (!e.tg || (f.window && now - e._t > f.window * 1000)) continue;
      let s = out.get(e.ip);
      if (!s) { s = new Set(); out.set(e.ip, s); }
      for (const t of e.tg) s.add(t);
    }
    return out;
  }

  // Antennas that saw each source in the window, whatever the other filters say.
  function seenByAll(f, now) {
    const out = new Map();
    for (const e of state.events) {
      if (f.window && now - e._t > f.window * 1000) continue;
      let s = out.get(e.ip);
      if (!s) { s = new Set(); out.set(e.ip, s); }
      s.add(e.a);
    }
    return out;
  }

  function perSourceFilter(list, f) {
    const seen = new Map(), counts = new Map();
    const all = f.single ? seenByAll(f, Date.now()) : null;
    const tagged = f.verdict || f.tag ? tagsByAll(f, Date.now()) : null;
    for (const e of list) {
      let s = seen.get(e.ip);
      if (!s) { s = new Set(); seen.set(e.ip, s); }
      s.add(e.a);
      counts.set(e.ip, (counts.get(e.ip) || 0) + 1);
    }
    return list.filter((e) => {
      if (f.multi && seen.get(e.ip).size < 2) return false;
      if (all && (all.get(e.ip) || new Set()).size !== 1) return false;
      if (tagged) {
        const tags = tagged.get(e.ip) || new Set();
        if (f.tag && ![...tags].some((t) => t === f.tag || t.startsWith(f.tag + ":"))) return false;
        if (f.verdict && verdictOf(tags) !== f.verdict) return false;
      }
      const n = counts.get(e.ip);
      if (f.minn && n < f.minn) return false;
      return !(f.maxn && n > f.maxn);
    });
  }

  function rebuild() {
    updateFilterCounts();
    const f = state.filters;
    const now = Date.now();
    ipCount.clear();
    for (const e of state.events) {
      if (e.ip && (!f.window || now - e._t <= f.window * 1000)) ipCount.set(e.ip, (ipCount.get(e.ip) || 0) + 1);
    }
    matching = state.events.filter((e) => matches(e, f, now));
    if (perSource(f)) matching = perSourceFilter(matching, f);
    sources.clear();
    sourceLayer.clearLayers();
    flashes.length = 0;  // the flash lines lived on that layer; drop the stale references
    rows = [];
    spectrumBins = new Float32Array(spectrum.width);
    spectrumListed = new Float32Array(spectrum.width);
    for (const e of matching) account(e, now);
    paint(true);
    if (!$("tab-tops").hidden) renderTops(matching);
  }

  function account(e, now) {
    if (e.k === "sensor") return;
    const w = weightOf(e);
    upsertSource(e, w, now, state.filters.window * 1000);
    addToRows(e, w);
    for (const p of eventPorts(e)) {
      const span = portSpan(p, spectrumBins.length);
      if (!span) continue;
      for (let x = span[0]; x < span[1]; x++) {
        spectrumBins[x] += w;
        if (e.i) spectrumListed[x] += w;
      }
    }
  }

  let dirty = false;
  let needsRebuild = false;
  function paint(all) {
    if (state.paused && !all) return;
    renderList(matching);
    if (!$("tab-highlights").hidden && !$("highlights").contains(document.activeElement)) renderHighlights();
    $("m-shown").textContent = matching.length.toLocaleString();
    // From the records, not from the map: a source without a known place counts too.
    const ips = new Map();
    for (const e of matching) if (e.ip) ips.set(e.ip, ips.get(e.ip) || !!e.i);
    let listed = 0;
    for (const v of ips.values()) if (v) listed++;
    $("m-sources").textContent = ips.size.toLocaleString();
    $("m-ioc").textContent = listed.toLocaleString();
    drawSpectrum();
    drawWaterfall();
    renderTicker();
    dirty = false;
  }

  function ingest(batch) {
    const now = Date.now();
    const f = state.filters;
    for (const e of batch) {
      if (e.id <= state.lastId) continue;
      state.lastId = e.id;
      e._t = e.t ? e.t * 1000 : (Date.parse(e.ts) || now);
      state.events.push(e);
      if (e.ip) ipCount.set(e.ip, (ipCount.get(e.ip) || 0) + 1);
      if (e.a && e.k !== "summary" && !rawAntennas.has(e.a)) { rawAntennas.add(e.a); needsRebuild = true; }
      if (now - e._t < 10000) state.rateCount++;
      if (e.a) knowAntenna(e.a);  // the console's own markers have none
      for (const n of e.i || []) addCheck($("f-iocfeeds"), n, false);
      if (perSource(f)) {
        needsRebuild = true;
        if (audio.on && !state.paused && now - e._t < 5000 && matches(e, f, now) && passesSquelch(e, f)) sound(e);
        continue;
      }
      if (matches(e, f, now)) {
        matching.push(e);
        account(e, now);
        if (!state.paused && now - e._t < 5000 && e.k !== "sensor") {
          flash(e);
          if (audio.on) sound(e);
        }
      }
    }
    if (state.events.length > MAX_EVENTS) {
      const drop = state.events.length - MAX_EVENTS;
      state.events.splice(0, drop);
      if (matching.length && matching[0].id <= state.events[0].id) {
        matching = matching.filter((e) => e.id >= state.events[0].id);
      }
    }
    dirty = true;
  }

  // Events leave the window as time passes: trim and refresh a few times a minute.
  setInterval(() => {
    if (!state.filters || !state.filters.window) return;
    const limit = Date.now() - state.filters.window * 1000;
    if (matching.length && matching[0]._t < limit) rebuild();
    else refreshFades();
  }, 15000);

  setInterval(() => {
    if (!state.filters) return;
    if (needsRebuild && !state.paused) { needsRebuild = false; rebuild(); return; }
    if (dirty) paint(false);
    else if (!state.paused) drawWaterfall();
  }, 500);

  setInterval(() => {
    if (!state.paused && !$("tab-tops").hidden) renderTops(matching);
  }, 2000);

  setInterval(() => {
    state.rate = state.rateCount;
    state.rateCount = 0;
    $("m-rate").textContent = state.rate.toLocaleString();
    const d = new Date();
    $("clock-local").textContent = d.toLocaleTimeString([], { hour12: false });
    $("clock-utc").textContent = "UTC " + d.toISOString().slice(11, 19);
  }, 1000);

  /* -------------------------------------------------------------- alerts */

  function addAlerts(list, live) {
    for (const a of list) {
      if (state.alerts.some((x) => x.id === a.id)) continue;
      state.alerts.push(a);
      if (live) {
        state.unseenAlerts++;
        toast(a);
      }
    }
    state.alerts.sort((a, b) => a.id - b.id);
    if (state.alerts.length > 500) state.alerts.splice(0, state.alerts.length - 500);
    renderAlerts();
  }

  function alertAction(a) {
    if (a.pattern) { showPattern(a.kind, a.pattern); return; }
    if (a.ip) setField("f-src", a.ip, false);
    else if (a.port !== undefined) setField("f-ports", a.port, false);
  }

  const ALERT_NAMES = { new_listed_source: "new listed source", listed_digest: "listed, hourly",
    watched: "watched address", port_spike: "port spike", new_data_port: "first data on a port", new_pattern: "new pattern",
    trend: "tag trend", targeted_password: "targeted password" };
  let alertType = "";

  function renderAlertTypes() {
    const counts = new Map();
    for (const a of state.alerts) counts.set(a.type, (counts.get(a.type) || 0) + 1);
    if (alertType && !counts.has(alertType)) alertType = "";
    const chip = (type, label, n) => {
      const b = document.createElement("button");
      b.className = "btn small";
      b.setAttribute("aria-pressed", String(alertType === type));
      b.textContent = `${label} ${n}`;
      b.addEventListener("click", () => { alertType = type; renderAlerts(); });
      return b;
    };
    $("alert-types").replaceChildren(chip("", "all", state.alerts.length),
      ...[...counts].sort((a, b) => b[1] - a[1]).map(([t, n]) => chip(t, ALERT_NAMES[t] || t, n)));
  }

  function renderAlerts() {
    const ol = $("alerts");
    renderAlertTypes();
    const shown = alertType ? state.alerts.filter((a) => a.type === alertType) : state.alerts;
    ol.replaceChildren(...shown.slice().reverse().map((a) => {
      const li = document.createElement("li");
      li.className = "alert " + a.type;
      const t = document.createElement("time");
      t.textContent = timeOf(a.t * 1000);
      const title = document.createElement("b");
      title.textContent = a.title;
      const detail = document.createElement("span");
      detail.textContent = a.detail || "";
      li.append(t, title, detail);
      pressable(li, () => alertAction(a));
      return li;
    }));
    $("alerts-hint").hidden = state.alerts.length > 0;
    const badge = $("alert-count");
    badge.hidden = !state.unseenAlerts;
    badge.textContent = state.unseenAlerts;
  }

  // Critical alerts stay until clicked, sound even with the audio off, flash the tab title
  // and, when allowed, show a desktop notification.
  let titleTimer = null;
  let alarmCtx = null;
  function critical(a) {
    try {
      // Its own context: the traffic audio's one is suspended when the audio is off.
      alarmCtx = alarmCtx || new (window.AudioContext || window.webkitAudioContext)();
      const ctx = alarmCtx;
      if (ctx.state === "suspended") ctx.resume();
      [0, 0.25, 0.5].forEach((d) => {
        const o = ctx.createOscillator(), g = ctx.createGain();
        o.frequency.value = 1320; o.type = "square";
        g.gain.setValueAtTime(0.0001, ctx.currentTime + d);
        g.gain.exponentialRampToValueAtTime(0.15, ctx.currentTime + d + 0.01);
        g.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + d + 0.18);
        o.connect(g).connect(ctx.destination);
        o.start(ctx.currentTime + d); o.stop(ctx.currentTime + d + 0.2);
      });
    } catch (err) { /* no sound */ }
    try {
      if ("Notification" in window && Notification.permission === "granted") {
        const n = new Notification(a.title, { body: a.detail || "", tag: "flensburg-" + (a.ip || a.id), requireInteraction: true });
        n.onclick = () => { window.focus(); alertAction(a); n.close(); };
      }
    } catch (err) { /* none */ }
    if (!titleTimer) {
      const base = document.title;
      let on = false;
      titleTimer = setInterval(() => { on = !on; document.title = on ? "🚨 " + a.title : base; }, 1000);
      const stop = () => { clearInterval(titleTimer); titleTimer = null; document.title = base; window.removeEventListener("focus", stop); };
      if (!document.hidden) setTimeout(stop, 6000); else window.addEventListener("focus", stop);
    }
  }

  function toast(a) {
    const box = $("toasts");
    const div = document.createElement("div");
    div.className = "toast " + a.type + (a.level === "critical" ? " critical" : "");
    const b = document.createElement("b");
    b.textContent = a.title;
    const s = document.createElement("span");
    s.textContent = a.detail || "";
    div.append(b, s);
    pressable(div, () => { alertAction(a); div.remove(); });
    box.prepend(div);
    if (a.level === "critical") {
      critical(a);
      return;
    }
    while (box.querySelectorAll(".toast:not(.critical)").length > 3) box.querySelector(".toast:not(.critical):last-child")?.remove();
    setTimeout(() => div.remove(), 7000);
  }

  /* ---------------------------------------------------------------- actors */

  let actorsBy = "ip";
  let actorRows = [];
  let currentActor = null;
  const VERDICT_CLS = { malicious: "verdict malicious", suspicious: "verdict suspicious", benign: "verdict benign", unknown: "verdict unknown" };

  async function loadActors() {
    $("actors-verdict").parentElement.hidden = actorsBy === "tracked";
    if (actorsBy === "tracked") return loadTracked();
    const list = $("actors");
    $("actors-hint").textContent = "working…";
    let d;
    try {
      const q = hashQuery();
      q.set("w", windowSeconds());
      q.set("by", actorsBy);
      q.set("limit", "100");
      const r = await fetch(`/api/actors?${q}`);
      if (!r.ok) { $("actors-hint").textContent = await r.text(); list.replaceChildren(); return; }
      d = await r.json();
    } catch (err) { $("actors-hint").textContent = "the console did not answer"; return; }
    const show = $("actors-verdict").value;
    actorRows = d.rows.filter((a) => !show
      || (show === "recurring" ? a.days >= 2 : a.verdict === "malicious" || a.verdict === "suspicious"));
    const what = { ip: "addresses", campaign: "campaigns", org: "organisations" }[actorsBy];
    const scope = d.filtered ? "matching the filters" : "in this window";
    $("actors-hint").textContent = actorRows.length
      ? `${actorRows.length} ${what} ${scope}, by offender score.${d.memory ? "" : " Days seen need the long memory."}`
      : `No ${what} ${scope}${show ? " with this choice" : ""}.`;
    const top = actorRows.length ? actorRows[0].score || 1 : 1;
    list.replaceChildren(...actorRows.map((a, i) => {
      const item = document.createElement("li");
      item.className = "actor" + (a.listed ? " has-listed" : "");
      const head = document.createElement("div");
      head.className = "actor-head";
      const rank = Object.assign(document.createElement("span"), { className: "rank", textContent: String(i + 1) });
      const name = Object.assign(document.createElement("span"), { className: "label", textContent: a.name });
      const v = badge(a.verdict, VERDICT_CLS[a.verdict] || "");
      const sc = Object.assign(document.createElement("span"), { className: "n", textContent: a.score.toFixed(0), title: "offender score" });
      head.append(rank, name, v, sc);
      const bar = document.createElement("div");
      bar.className = "score-bar";
      bar.style.setProperty("--w", `${Math.max(2, Math.round(a.score / top * 100))}%`);
      const meta = document.createElement("div");
      meta.className = "meta";
      const bits = [];
      if (a.kind !== "ip") bits.push(`${a.ips} addresses`);
      else if (a.org) bits.push(`${a.cc ? a.cc + " · " : ""}${a.org}`);
      bits.push(`${a.records.toLocaleString()} records`);
      if (a.days > 1) bits.push(`seen on ${a.days} days`);
      bits.push(`last ${age(a.last)}`);
      if (a.listed) bits.push(`${a.listed} listed`);
      if (a.research) bits.push(`research: ${a.research}`);
      meta.textContent = bits.join(" · ");
      const chips = document.createElement("div");
      chips.className = "actor-chips";
      for (const t of a.tags) chips.append(Object.assign(document.createElement("span"), { className: "chip did", textContent: t }));
      for (const t of a.techniques.slice(0, 4)) chips.append(Object.assign(document.createElement("span"), { className: "chip", textContent: t, title: "MITRE ATT&CK" }));
      item.append(head, bar, meta, chips);
      pressable(item, () => openActor(a));
      return item;
    }));
  }

  for (const b of document.querySelectorAll("[data-actors]")) {
    b.addEventListener("click", () => {
      actorsBy = b.dataset.actors;
      for (const o of document.querySelectorAll("[data-actors]")) o.setAttribute("aria-pressed", String(o === b));
      loadActors();
    });
  }
  $("actors-verdict").addEventListener("change", loadActors);
  $("actors-help").addEventListener("click", () => toast({ type: "info", title: "Offender score",
    detail: "Exploits 10 each (up to 3), bot family 8, shell or download 8, logins 3 plus one point per five passwords, techniques 3, probes 1; then ports (square root), records (log), IoC lists 2, hours active and days seen. Research scanners keep a fifth unless they did something aggressive. In a group the busiest address counts in full and the others half." }));

  function drawBars(canvas, points, fromTs, toTs, stepS, color) {
    canvas.width = Math.max(200, canvas.clientWidth);
    const ctx = canvas.getContext("2d");
    const w = canvas.width, h = canvas.height;
    ctx.fillStyle = "#14181c";
    ctx.fillRect(0, 0, w, h);
    if (!points.length) return;
    const bins = Math.max(1, Math.min(w, Math.ceil((toTs - fromTs) / stepS) + 1));
    const counts = new Float32Array(bins);
    for (const [t, n] of points) {
      const i = Math.min(bins - 1, Math.max(0, Math.floor((t - fromTs) / stepS)));
      counts[i] += n;
    }
    let max = 1;
    for (const v of counts) max = Math.max(max, v);
    const bw = w / bins;
    ctx.fillStyle = color;
    for (let i = 0; i < bins; i++) {
      if (!counts[i]) continue;
      const bh = Math.max(2, Math.log2(1 + counts[i]) / Math.log2(1 + max) * (h - 14));
      ctx.fillRect(i * bw, h - 12 - bh, Math.max(1, bw - 1), bh);
    }
    ctx.fillStyle = COLORS.text;
    ctx.font = "10px ui-monospace, monospace";
    const fmt = (t) => new Date(t * 1000).toLocaleString([], { hour12: false, month: "2-digit", day: "2-digit", hour: stepS < 86400 ? "2-digit" : undefined, minute: stepS < 86400 ? "2-digit" : undefined });
    ctx.fillText(fmt(fromTs), 2, h - 2);
    const end = fmt(toTs);
    ctx.fillText(end, w - ctx.measureText(end).width - 2, h - 2);
  }

  async function openActor(a, tracked) {
    currentActor = { row: a, d: null, tracked: tracked || null };
    $("actor-track-form").hidden = true;
    $("actor-track").hidden = !!tracked;
    $("actor-tracked").hidden = !tracked;
    $("actor-main").hidden = false;
    $("actor-title").textContent = a.kind === "ip" ? a.name : `${a.name}`;
    $("actor-badges").replaceChildren(badge("loading…", "dim"));
    $("actor-state").textContent = "";
    if (!$("actor").open) $("actor").showModal();
    if (tracked) renderTracked(tracked);  // after opening: its chart needs a width
    if (!a.members.length) {
      // A tracked actor none of whose addresses is in the console's window right now.
      $("actor-badges").replaceChildren(badge("not seen in the console's memory window", "dim"));
      for (const id of ["actor-kv", "actor-attack", "actor-score", "actor-tags", "actor-ports", "actor-members", "actor-patterns", "actor-where"]) $(id).replaceChildren();
      return;
    }
    let d;
    try {
      const r = await fetch(`/api/actors/dossier?w=${windowSeconds()}&ips=${encodeURIComponent(a.members.join(","))}`);
      if (!r.ok) { $("actor-badges").replaceChildren(badge(await r.text(), "dim")); return; }
      d = await r.json();
    } catch (err) { $("actor-badges").replaceChildren(badge("the console did not answer", "dim")); return; }
    currentActor.d = d;
    const kindName = { ip: "single address", campaign: "campaign", tracked: "tracked actor", org: a.research ? "research scanner" : "network" }[a.kind];
    $("actor-badges").replaceChildren(
      badge(`verdict: ${d.verdict}`, VERDICT_CLS[d.verdict] || ""),
      badge(kindName), badge(`score ${d.score.toFixed(0)}`),
      ...(d.members.some((m) => m.listed.length) ? [badge(`${d.members.filter((m) => m.listed.length).length} in IoC lists`, "listed")] : []),
      ...(a.research ? [badge(`research scanner: ${a.research}`, "research")] : []));
    const daysSeen = d.history ? d.history.length : 0;
    fillKv($("actor-kv"), [
      ["Addresses", `${d.ips}${a.ips > d.ips ? ` (of ${a.ips}; the dossier holds the top ${d.ips})` : ""}`],
      ["Records", d.records.toLocaleString()],
      ["Kinds", Object.entries(d.kinds).map(([k, n]) => `${k} ${n}`).join(" · ")],
      ["First seen", new Date(d.first * 1000).toLocaleString([], { hour12: false })],
      ["Last seen", `${new Date(d.last * 1000).toLocaleString([], { hour12: false })} (${age(d.last)})`],
      ["Active for", duration(d.last - d.first)],
      ["Days seen", d.history ? `${daysSeen} in the long memory` : ""],
      ["Antennas", d.antennas.join(", ")],
      ["Networks", d.networks.length > 1 ? `${d.networks.length} networks` : (d.networks[0] ? `AS${d.networks[0][0]} ${d.networks[0][1]}` : "")],
      ["Countries", d.countries.map(([c, n]) => `${c} ${n}`).join(" · ")],
    ]);
    const lastHour = Math.floor(Date.now() / 3600000) * 3600;
    // At least a day wide, so one busy hour reads as a burst, not as a full bar.
    const firstHour = Math.min(d.hours.length ? d.hours[0][0] : lastHour, lastHour - 23 * 3600);
    drawBars($("actor-hours"), d.hours, firstHour, Math.max(lastHour, d.hours.length ? d.hours[d.hours.length - 1][0] : lastHour), 3600, COLORS.unlisted);
    $("actor-hours-note").textContent = d.hours_partial ? "Recent records only — older activity per address is not kept, so this is not the whole span." : "";
    $("actor-history-box").hidden = !(d.history && d.history.length);
    if (d.history && d.history.length) {
      const today = Math.floor(Date.now() / 86400000) * 86400;
      drawBars($("actor-days"), d.history.map(([day, n]) => [day, n]), Math.min(d.history[0][0], today - 13 * 86400), today, 86400, COLORS.listed);
    }
    // ATT&CK by tactic
    const byTactic = new Map();
    for (const t of d.techniques) {
      if (!byTactic.has(t.tactic)) byTactic.set(t.tactic, []);
      byTactic.get(t.tactic).push(t);
    }
    $("actor-attack").replaceChildren(...[...byTactic.entries()].map(([tactic, list]) => {
      const row = document.createElement("div");
      row.className = "tactic";
      row.append(Object.assign(document.createElement("span"), { className: "tactic-name", textContent: tactic }));
      const box = document.createElement("div");
      box.className = "tag-chips";
      for (const t of list) {
        box.append(Object.assign(document.createElement("a"), {
          className: "chip attack", href: t.url, target: "_blank", rel: "noopener noreferrer",
          textContent: `${t.id} ${t.name}${d.ips > 1 ? ` · ${t.members}` : ""}`,
          title: `${t.members} of ${d.ips} addresses · opens attack.mitre.org`,
        }));
      }
      row.append(box);
      return row;
    }));
    if (!d.techniques.length) $("actor-attack").append(Object.assign(document.createElement("p"), { className: "hint", textContent: "Nothing mapped yet." }));
    $("actor-score").replaceChildren(...d.score_parts.map(([k, v]) => li(k, v.toFixed(1))));
    $("actor-tags").replaceChildren(...d.tags.filter((t) => t.family !== "network" || d.ips === 1).slice(0, 16).map((t) =>
      li(`${t.family}: ${t.name}`, d.ips > 1 ? `${t.members}/${d.ips}` : "", () => { $("actor").close(); setField("f-tag", t.tag, false); }, t.intent === "malicious" ? "listed" : "")));
    $("actor-exploits-box").hidden = !d.exploits.length;
    $("actor-exploits").replaceChildren(...d.exploits.map((x) => li(x, "")));
    $("actor-commands-box").hidden = !d.commands.length;
    $("actor-commands").replaceChildren(...d.commands.map((c) => {
      const item = document.createElement("li");
      item.append(Object.assign(document.createElement("code"), { textContent: c }), Object.assign(document.createElement("span"), { className: "n" }));
      return item;
    }));
    renderServers(d.servers || [], d.ips, "actor", "actor");
    $("actor-creds-box").hidden = !d.credentials.length && !d.credentials_unknown;
    const unknown = d.credentials_unknown ? `${d.credentials_unknown.toLocaleString()} with a password the decoy could not read` : "";
    $("actor-creds-n").textContent = [d.credentials_total > d.credentials.length ? `the 30 most tried of ${d.credentials_total}` : "", unknown].filter(Boolean).join(" · ");
    $("actor-creds").replaceChildren(...d.credentials.map(([u, pw, n]) => li(credLabel(u, pw), n > 1 ? n : "")));
    const sharedCreds = d.shared_credentials || [];
    $("actor-shared-creds-box").hidden = !sharedCreds.length;
    $("actor-shared-creds").replaceChildren(...sharedCreds.map(([u, pw, m]) =>
      li(credLabel(u, pw), `${m}/${d.ips} addresses`, () => { $("actor").close(); setField("f-text", pw, false); }, "listed")));
    $("actor-ports").replaceChildren(...d.ports.slice(0, 20).map(([p, n]) => li(String(p), n)));
    $("actor-members").replaceChildren(...d.members.map((m) => {
      const tr = document.createElement("tr");
      const ipTd = document.createElement("td");
      const link = Object.assign(document.createElement("button"), { className: "link", type: "button", textContent: m.ip });
      link.addEventListener("click", () => { $("actor").close(); openProfile(m.ip); });
      ipTd.append(link);
      if (m.listed.length) ipTd.append(" ", badge("listed", "listed"));
      const tm = currentActor.tracked && currentActor.tracked.members.find((x) => x.ip === m.ip);
      if (tm && tm.how !== "saved") ipTd.append(" ", Object.assign(badge(tm.how, "new"), { title: tm.via ? "through " + tm.via : "" }));
      const fmt = (t) => new Date(t * 1000).toLocaleString([], { hour12: false, month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
      tr.append(ipTd,
        Object.assign(document.createElement("td"), { textContent: `${m.cc || ""} ${m.asn ? "AS" + m.asn : ""} ${m.org || ""}`.trim() }),
        Object.assign(document.createElement("td"), { textContent: m.verdict, className: "v-" + m.verdict }),
        Object.assign(document.createElement("td"), { className: "num", textContent: m.score.toFixed(0) }),
        Object.assign(document.createElement("td"), { className: "num", textContent: m.n.toLocaleString() }),
        Object.assign(document.createElement("td"), { className: "num", textContent: m.days || "" }),
        Object.assign(document.createElement("td"), { textContent: fmt(m.first) }),
        Object.assign(document.createElement("td"), { textContent: fmt(m.last) }),
        Object.assign(document.createElement("td"), { className: "mono", textContent: m.techniques.join(" ") }));
      return tr;
    }));
    $("actor-patterns").replaceChildren(...d.patterns.filter((p) => !p.common).slice(0, 20).map((p) =>
      li(`${patternTitle(p)}`, d.ips > 1 ? `${p.members}/${d.ips} · ${p.sources} in all` : `${p.sources} sources`,
         () => { $("actor").close(); showPattern(p.kind, p.id); })));
    if (!$("actor-patterns").children.length) $("actor-patterns").append(li("none", ""));
    $("actor-where").replaceChildren(
      ...d.countries.map(([c, n]) => li(c, n)),
      ...d.networks.map(([asn, org, n]) => li(`AS${asn} ${org}`, n, () => { $("actor").close(); openNetwork({ asn }); })));
  }

  /* -------------------------------------------------------- tracked actors */

  let trackedRows = [];

  async function loadTracked() {
    const list = $("actors");
    $("actors-hint").textContent = "working…";
    let d;
    try {
      const r = await fetch("/api/tracked");
      if (!r.ok) { $("actors-hint").textContent = await r.text(); list.replaceChildren(); return; }
      d = await r.json();
    } catch (err) { $("actors-hint").textContent = "the console did not answer"; return; }
    trackedRows = d.rows;
    $("actors-hint").textContent = trackedRows.length
      ? `${trackedRows.length} tracked actors, most recently seen first.`
      : "No tracked actor yet: open an actor and use “Track as…” to give it a name.";
    list.replaceChildren(...trackedRows.map((t) => {
      const item = document.createElement("li");
      item.className = "actor tracked";
      const head = document.createElement("div");
      head.className = "actor-head";
      const icon = Object.assign(document.createElement("span"), { className: "rank", textContent: t.alert === "critical" ? "🚨" : t.alert === "off" ? "·" : "⚑", title: `alerts: ${t.alert}` });
      const name = Object.assign(document.createElement("span"), { className: "label", textContent: t.name });
      const extra = t.new_24h ? badge(`${t.new_24h} new in 24 h`, "new") : document.createTextNode("");
      const n = Object.assign(document.createElement("span"), { className: "n", textContent: `${t.ips}`, title: "addresses" });
      head.append(icon, name, extra, n);
      const meta = document.createElement("div");
      meta.className = "meta";
      const bits = [`${t.ips} addresses${t.auto ? ` (${t.auto} found on their own)` : ""}`,
        t.last_seen ? `last ${age(t.last_seen)}` : "not seen since saved",
        `seen on ${t.days} days`, `${t.today.toLocaleString()} records today`,
        `${t.alive.length} in the window`];
      meta.textContent = bits.join(" · ");
      const spark = document.createElement("div");
      spark.className = "week";
      const max = Math.max(1, ...t.week);
      for (const v of t.week) {
        const b = document.createElement("span");
        b.style.height = `${Math.max(v ? 2 : 0, Math.round(v / max * 14))}px`;
        b.title = `${v} records`;
        spark.append(b);
      }
      spark.title = "records per day, last 7 days";
      item.append(head, meta, spark);
      if (t.note) item.append(Object.assign(document.createElement("div"), { className: "meta note", textContent: t.note }));
      pressable(item, () => openTracked(t.id));
      return item;
    }));
  }

  async function openTracked(id) {
    let t;
    try {
      const r = await fetch(`/api/tracked/${id}`);
      if (!r.ok) { toast({ type: "info", title: "Tracked actor", detail: await r.text() }); return; }
      t = await r.json();
    } catch (err) { return; }
    const row = trackedRows.find((x) => x.id === id);
    const alive = row ? row.alive : t.members.map((m) => m.ip).slice(0, 200);
    openActor({ kind: "tracked", id: `tracked:${id}`, name: t.name, members: alive, ips: t.ips, research: null }, t);
  }

  function renderTracked(t) {
    $("actor-title").textContent = t.name;
    $("tracked-name").value = t.name;
    $("tracked-note").value = t.note || "";
    $("tracked-alert").value = t.alert;
    $("tracked-add").value = "";
    $("tracked-state").textContent = "";
    $("tracked-meta").textContent = `saved ${new Date(t.created * 1000).toLocaleDateString()}, ${t.ips} addresses, ${t.anchors} fingerprints and networks`;
    const today = Math.floor(Date.now() / 86400000) * 86400;
    const hist = t.history.map(([day, n]) => [day, n]);
    drawBars($("tracked-days"), hist, Math.min(hist.length ? hist[0][0] : today, today - 13 * 86400), today, 86400, COLORS.listed);
    $("tracked-anchors").replaceChildren(...t.anchors_list.map((a) => {
      const item = li(`${a.kind === "pattern" ? "" : a.kind + ": "}${a.label}`, "");
      const x = Object.assign(document.createElement("button"), { className: "link", type: "button", textContent: "remove", title: "Stop recognising the actor by this" });
      x.addEventListener("click", (ev) => { ev.stopPropagation(); patchTracked({ remove_anchors: [[a.kind, a.value]] }); });
      item.querySelector(".n").replaceWith(x);
      return item;
    }));
    if (!t.anchors_list.length) $("tracked-anchors").append(li("its addresses only", ""));
    $("tracked-members").replaceChildren(...t.members.slice(0, 300).map((m) => {
      const label = `${m.ip}${m.how !== "saved" ? ` · ${m.how}` : ""}${m.via ? ` (${m.via})` : ""}`;
      const item = li(label, "", () => { $("actor").close(); openProfile(m.ip); }, m.how === "auto" || m.how === "network" ? "listed" : "");
      const x = Object.assign(document.createElement("button"), { className: "link", type: "button", textContent: "remove", title: `last ${age(m.last)}, ${m.n} records` });
      x.addEventListener("click", (ev) => { ev.stopPropagation(); patchTracked({ remove_ips: [m.ip] }); });
      item.querySelector(".n").replaceWith(x);
      return item;
    }));
    const merge = $("tracked-merge");
    merge.replaceChildren(new Option("…", ""), ...trackedRows.filter((x) => x.id !== t.id).map((x) => new Option(x.name, x.id)));
  }

  async function patchTracked(body) {
    const t = currentActor && currentActor.tracked;
    if (!t) return null;
    $("tracked-state").textContent = "saving…";
    const r = await fetch(`/api/tracked/${t.id}`, { method: "PATCH", headers: HEADERS, body: JSON.stringify(body) });
    if (!r.ok) { $("tracked-state").textContent = await r.text(); return null; }
    const res = await r.json();
    currentActor.tracked = res;
    renderTracked(res);
    $("tracked-state").textContent = "saved";
    if (actorsBy === "tracked") loadTracked();
    return res;
  }

  $("tracked-save").addEventListener("click", () => {
    const add = $("tracked-add").value.trim();
    const body = { name: $("tracked-name").value, note: $("tracked-note").value, alert: $("tracked-alert").value };
    if (add) body[add.includes("/") ? "add_nets" : "add_ips"] = add.split(/[\s,;]+/).filter(Boolean);
    patchTracked(body);
  });
  $("tracked-merge-go").addEventListener("click", async () => {
    const into = $("tracked-merge").value;
    const t = currentActor && currentActor.tracked;
    if (!into || !t) return;
    const res = await patchTracked({ merge_into: Number(into) });
    if (res) { await loadTracked(); openTracked(res.id); }
  });
  $("tracked-delete").addEventListener("click", async () => {
    const t = currentActor && currentActor.tracked;
    if (!t) return;
    if ($("tracked-delete").dataset.sure !== "1") {
      $("tracked-delete").dataset.sure = "1";
      $("tracked-delete").textContent = "Click again to stop tracking";
      setTimeout(() => { $("tracked-delete").dataset.sure = ""; $("tracked-delete").textContent = "Stop tracking"; }, 4000);
      return;
    }
    const r = await fetch(`/api/tracked/${t.id}`, { method: "DELETE", headers: HEADERS });
    $("tracked-delete").dataset.sure = "";
    $("tracked-delete").textContent = "Stop tracking";
    if (r.ok) { $("actor").close(); if (actorsBy === "tracked") loadTracked(); }
  });

  $("actor-track").addEventListener("click", () => {
    const d = currentActor && currentActor.d;
    if (!d) return;
    $("track-name").value = currentActor.row.name.replace(/[^\w .:/+#()-]+/g, " ").replace(/\s+/g, " ").trim().slice(0, 60);
    $("track-nets").value = "";
    $("track-state").textContent = "";
    const anchors = d.patterns.filter((p) => p.anchor);
    $("track-anchors").replaceChildren(...anchors.map((p) => {
      const item = document.createElement("li");
      const box = Object.assign(document.createElement("input"), { type: "checkbox", checked: p.suggested, value: p.id });
      const label = document.createElement("label");
      label.append(box, ` ${patternTitle(p)} `,
        Object.assign(document.createElement("span"), { className: "hint", textContent: `${p.members} of these addresses, ${p.sources} sources in all${p.suggested ? "" : " (shared with others)"}` }));
      item.append(label);
      return item;
    }));
    if (!anchors.length) $("track-anchors").append(Object.assign(document.createElement("li"), { className: "hint", textContent: "No fingerprint can anchor it: it will be recognised by its addresses (and the networks you give)." }));
    $("actor-track-form").hidden = false;
    $("track-name").focus();
  });
  $("track-cancel").addEventListener("click", () => { $("actor-track-form").hidden = true; });
  $("actor-track-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const d = currentActor && currentActor.d;
    if (!d) return;
    const body = {
      name: $("track-name").value, alert: $("track-alert").value,
      ips: d.members.map((m) => m.ip),
      nets: $("track-nets").value.split(/[\s,;]+/).filter(Boolean),
      patterns: [...$("track-anchors").querySelectorAll("input:checked")].map((b) => b.value),
    };
    $("track-state").textContent = "saving…";
    const r = await fetch("/api/tracked", { method: "POST", headers: HEADERS, body: JSON.stringify(body) });
    if (!r.ok) { $("track-state").textContent = await r.text(); return; }
    const t = await r.json();
    $("track-state").textContent = "";
    $("actor-track-form").hidden = true;
    trackedRows = (await (await fetch("/api/tracked")).json()).rows;
    openTracked(t.id);
    toast({ type: "info", title: `Tracking ${t.name}`, detail: `${t.ips} addresses, ${t.anchors} fingerprints and networks` });
  });

  // The download servers an actor pointed to, oldest first, each with a bar over the whole period.
  function renderServers(list, total, prefix, dialog) {
    $(prefix + "-servers-box").hidden = !list.length;
    const from = Math.min(...list.map((s) => s.first)), to = Math.max(...list.map((s) => s.last));
    const span = Math.max(1, to - from);
    const when = (t) => new Date(t * 1000).toLocaleString([], { hour12: false, month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
    $(prefix + "-servers").replaceChildren(...list.map((s) => {
      const tr = document.createElement("tr");
      const cell = (text, className) => Object.assign(document.createElement("td"), { textContent: text, className: className || "" });
      const host = cell("");
      const link = Object.assign(document.createElement("button"), { className: "link mono", type: "button", textContent: s.host, title: "The sources that point to it" });
      link.addEventListener("click", () => { $(dialog).close(); showPattern("host", s.id); });
      host.append(link);
      const life = cell("", "life");
      const bar = document.createElement("span");
      bar.style.left = `${100 * (s.first - from) / span}%`;
      bar.style.width = `${Math.max(1.5, 100 * (s.last - s.first) / span)}%`;
      life.append(bar);
      const marks = cell((s.markers || []).join(" "), "marks");
      marks.title = marks.textContent;
      tr.append(host, cell((s.ports || []).join(", "), "marks"), marks, cell(when(s.first)), cell(when(s.last)), life,
        cell(`${s.members}/${total}`, "num"), cell(s.peak.toLocaleString(), "num"), cell(s.records.toLocaleString(), "num"));
      return tr;
    }));
  }

  function actorIndicators() {
    const d = currentActor && currentActor.d;
    if (!d) return "";
    const lines = [`# ${currentActor.row.name} — ${d.ips} addresses, verdict ${d.verdict}`,
      `# first ${new Date(d.first * 1000).toISOString()} last ${new Date(d.last * 1000).toISOString()}`,
      "", "## addresses", ...d.members.map((m) => m.ip)];
    if (d.servers.length) lines.push("", "## servers named in payloads (not contacted), oldest first",
      ...d.servers.map((s) => `${s.host}  # ${new Date(s.first * 1000).toISOString()} to ${new Date(s.last * 1000).toISOString()}`));
    if (d.techniques.length) lines.push("", "## MITRE ATT&CK", ...d.techniques.map((t) => `${t.id} ${t.name}`));
    return lines.join("\n") + "\n";
  }

  async function copyText(text, btn) {
    const old = btn.textContent;
    try {
      if (window.isSecureContext && navigator.clipboard) await navigator.clipboard.writeText(text);
      else {
        const ta = Object.assign(document.createElement("textarea"), { value: text });
        ta.style.position = "fixed"; ta.style.opacity = "0";
        $("actor").append(ta); ta.select();
        const ok = document.execCommand("copy");
        ta.remove();
        if (!ok) throw new Error("copy refused");
      }
      btn.textContent = "Copied";
    } catch (err) { btn.textContent = "Copy failed"; }
    setTimeout(() => { btn.textContent = old; }, 1500);
  }

  $("actor-live").addEventListener("click", () => {
    if (!currentActor || !currentActor.d) return;
    setField("f-src", currentActor.d.members.map((m) => m.ip).join(", "), false);
    $("actor").close();
    selectTab("live");
  });
  $("actor-watch").addEventListener("click", async () => {
    if (!currentActor || !currentActor.d) return;
    const ips = currentActor.d.members.map((m) => m.ip).slice(0, 50);
    $("actor-state").textContent = `adding ${ips.length}…`;
    let failed = 0;
    for (const ip of ips) {
      const res = await addWatch(ip, `actor: ${currentActor.row.name}`.slice(0, 120));
      if (res.error) failed++;
    }
    $("actor-state").textContent = failed ? `${ips.length - failed} watched, ${failed} refused` : `${ips.length} watched`;
  });
  $("actor-iocs").addEventListener("click", () => copyText(actorIndicators(), $("actor-iocs")));
  $("actor-prompt").addEventListener("click", () => {
    if (!currentActor || !currentActor.d) return;
    const d = currentActor.d;
    const out = {
      task: "Assess this actor from all its addresses: what kind of actor it is (research scanner, botnet, brute forcer, exploit campaign, human operator), what it is after, how it behaves over time and across addresses, whether the addresses really belong together, and what a defender should do. Separate what the data shows from what you infer.",
      context: "These records come from an Internet-facing sensor that exposes no real service: a tarpit, decoy services, a listener that keeps the first bytes clients send, and a make-believe BusyBox shell. Every connection is unsolicited. Logins are what scanners tried against decoys. Nothing named in payloads was fetched. Times are UTC. The grouping and the offender score are the console's own heuristics.",
      actor: { name: currentActor.row.name, grouping: currentActor.row.kind, addresses: d.ips, records: d.records,
        first_seen: new Date(d.first * 1000).toISOString(), last_seen: new Date(d.last * 1000).toISOString(),
        verdict: d.verdict, offender_score: d.score, score_parts: Object.fromEntries(d.score_parts),
        days_seen: d.history ? d.history.length : undefined },
      mitre_attack: d.techniques.map((t) => ({ id: t.id, name: t.name, tactic: t.tactic, addresses: t.members })),
      behaviour: { kinds: d.kinds, tags: d.tags.map((t) => ({ tag: t.tag, about: t.about, addresses: t.members })),
        exploits: d.exploits, shell_commands: d.commands, servers_named: d.servers.map((s) => ({ host: s.host, first: new Date(s.first * 1000).toISOString(), last: new Date(s.last * 1000).toISOString(), addresses_pointing_to_it: s.members, records: s.records })),
        logins: d.credentials.slice(0, 20).map(([u, , n]) => ({ user: u, tries: n })),
        logins_with_unreadable_password: d.credentials_unknown || undefined,
        ports: d.ports.slice(0, 20), shared_patterns: d.patterns.filter((p) => !p.common).slice(0, 15).map((p) => `${p.kind}: ${p.label} (${p.members} of these addresses, ${p.sources} sources in all)`) },
      infrastructure: { countries: d.countries, networks: d.networks.map(([a, o, n]) => `AS${a} ${o} (${n})`),
        addresses: d.members.slice(0, 60).map((m) => ({ ip: m.ip, cc: m.cc, asn: m.asn, org: m.org, verdict: m.verdict, records: m.n, days_seen: m.days, ioc_lists: m.listed, research: m.research })) },
      hourly_activity: d.hours.slice(-72),
      hourly_activity_note: d.hours_partial ? `only the most recent records per address are kept, so these hours cover roughly from ${d.hours_from ? new Date(d.hours_from * 1000).toISOString() : "?"} to last seen, not the whole span` : undefined,
    };
    copyText(JSON.stringify(out, null, 2), $("actor-prompt"));
  });
  $("actor-json").addEventListener("click", () => {
    if (!currentActor || !currentActor.d) return;
    const blob = new Blob([JSON.stringify({ actor: currentActor.row, dossier: currentActor.d }, null, 2)], { type: "application/json" });
    const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: `actor-${currentActor.row.id.replace(/[^a-z0-9.-]+/gi, "_")}.json` });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  });

  /* ------------------------------------------------------------- watchlist */

  async function loadWatch() {
    const r = await fetch("/api/watch");
    if (!r.ok) { $("open-watch").hidden = true; return; }
    renderWatch((await r.json()).entries);
  }

  function renderWatch(entries) {
    $("watch-list").replaceChildren(...entries.map((w) => {
      const tr = document.createElement("tr");
      const addr = document.createElement("td");
      const b = Object.assign(document.createElement("button"), { className: "link", textContent: w.address, type: "button" });
      b.addEventListener("click", () => { $("watch").close(); setField("f-src", w.address, false); });
      addr.append(b);
      const seen = document.createElement("td");
      if (w.last_seen) {
        const s = Object.assign(document.createElement("button"), { className: "link", type: "button", textContent: `${new Date(w.last_seen * 1000).toLocaleString([], { hour12: false })}${w.last_source !== w.address ? " · " + w.last_source : ""}` });
        s.addEventListener("click", () => { $("watch").close(); openProfile(w.last_source); });
        seen.append(s);
      } else seen.textContent = "not yet";
      const rm = document.createElement("td");
      if (w.fixed) rm.textContent = "config";
      else {
        const x = Object.assign(document.createElement("button"), { className: "link", textContent: "remove", type: "button" });
        x.addEventListener("click", async () => {
          const r = await fetch("/api/watch?address=" + encodeURIComponent(w.address), { method: "DELETE", headers: HEADERS });
          if (r.ok) renderWatch((await r.json()).entries);
        });
        rm.append(x);
      }
      tr.append(addr, td(w.note || "", ""), td(String(w.records), ""), seen, rm);
      return tr;
    }));
    if (!entries.length) {
      const tr = document.createElement("tr");
      const c = td("Nothing watched yet.", "dim");
      c.colSpan = 5;
      tr.append(c);
      $("watch-list").append(tr);
    }
  }

  async function addWatch(address, note) {
    const r = await fetch("/api/watch", { method: "PUT", headers: HEADERS, body: JSON.stringify({ address, note }) });
    if (!r.ok) return { error: await r.text() };
    const res = await r.json();
    renderWatch(res.entries);
    return res;
  }

  $("open-watch").addEventListener("click", () => {
    if (!$("watch").open) $("watch").showModal();
    loadWatch();
    notifyState();
  });
  $("watch-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const res = await addWatch($("watch-address").value.trim(), $("watch-note").value.trim());
    if (res.error) { $("watch-msg").textContent = res.error; return; }
    $("watch-msg").textContent = res.history ? `Watched. The history already has ${res.history} records from it.` : "Watched.";
    $("watch-address").value = "";
    $("watch-note").value = "";
  });
  $("watch-source").addEventListener("click", async () => {
    if (!detailEvent) return;
    const note = prompt(`Watch ${detailEvent.ip}: why? (optional)`, "");
    if (note === null) return;
    const res = await addWatch(detailEvent.ip, note);
    toast({ type: "info", title: res.error ? "Cannot watch" : `Watching ${detailEvent.ip}`, detail: res.error || "A critical alert as soon as it shows up again." });
  });
  function notifyState() {
    // Browsers allow notifications only on HTTPS pages (or localhost).
    const s = !window.isSecureContext ? "not available: browsers allow them only on HTTPS pages (put the console behind a reverse proxy with HTTPS, or use an ntfy webhook for your phone)"
      : !("Notification" in window) ? "not available in this browser"
      : Notification.permission === "granted" ? "on"
      : Notification.permission === "denied" ? "blocked in the browser settings" : "";
    $("watch-notify-state").textContent = s;
    $("watch-notify").hidden = s === "on" || s.startsWith("not");
  }
  $("watch-notify").addEventListener("click", async () => {
    try { await Notification.requestPermission(); } catch (err) { /* none */ }
    notifyState();
  });

  /* ---------------------------------------------------------------- wall */

  function renderTicker() {
    if (!document.body.classList.contains("wall")) return;
    const box = $("ticker");
    const last = matching.slice(-8).reverse();
    const today = (state.status && state.status.today) || {};
    const totals = document.createElement("div");
    totals.className = "totals";
    for (const ct of Object.keys(CATEGORY_COLORS)) {
      if (!today[ct]) continue;
      const s = document.createElement("span");
      s.style.color = CATEGORY_COLORS[ct];
      s.textContent = `${CATEGORY_NAMES[ct]} ${today[ct].toLocaleString()}`;
      totals.append(s);
    }
    box.replaceChildren(totals, ...last.map((e) => {
      const div = document.createElement("div");
      const ports = eventPorts(e);
      const where = e.g ? e.g.cc || "" : "";
      div.className = e.i ? "listed" : e.rs ? "research" : "unlisted";
      div.textContent = `${timeOf(e._t)}  ${e.ip}  ${where}  → ${ports.length === 1 ? ports[0] : ports.length + " ports"}  ${e.k}  ${e.x || ""}`;
      return div;
    }));
  }

  function setWall(on) {
    document.body.classList.toggle("wall", on);
    $("ops").setAttribute("aria-pressed", String(on));
    if (on && document.documentElement.requestFullscreen && !document.fullscreenElement) {
      document.documentElement.requestFullscreen().catch(() => {});
    }
    if (!on && document.fullscreenElement) document.exitFullscreen().catch(() => {});
    setTimeout(() => { map.invalidateSize(); sizeCanvases(); rebuild(); }, 80);
  }

  $("ops").addEventListener("click", () => setWall(!document.body.classList.contains("wall")));
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && document.body.classList.contains("wall")) setWall(false);
  });
  document.addEventListener("fullscreenchange", () => {
    if (!document.fullscreenElement && document.body.classList.contains("wall")) setWall(false);
  });

  /* --------------------------------------------------------------- views */

  async function loadExploits() {
    try {
      const list = await (await fetch("/api/exploits")).json();
      state.exploits = Object.fromEntries(list.map((x) => [x.id, x]));
    } catch (err) { /* names fall back to ids */ }
  }

  async function loadNotes() {
    try {
      state.notes = await (await fetch("/api/notes")).json();
    } catch (err) { return; }
    const sel = $("f-label");
    const keep = sel.value;
    const labels = [...new Set(Object.values(state.notes).map((n) => n.label).filter(Boolean))].sort();
    for (const o of [...sel.options]) if (!["", "*", "-"].includes(o.value)) o.remove();
    for (const l of labels) sel.append(new Option(l, l));
    if ([...sel.options].some((o) => o.value === keep)) sel.value = keep;
  }

  async function saveNote(target, label, note, stateEl) {
    const r = await fetch("/api/notes/" + encodeURIComponent(target), {
      method: "PUT", headers: HEADERS, body: JSON.stringify({ label, note }) });
    if (!r.ok) { stateEl.textContent = await r.text(); return false; }
    stateEl.textContent = "saved";
    await loadNotes();
    if (state.filters) { state.filters = readFilters(); rebuild(); }
    return true;
  }

  async function loadViews(select) {
    try {
      const views = await (await fetch("/api/views")).json();
      const sel = $("views");
      const keep = select !== undefined ? select : sel.value;
      sel.replaceChildren(new Option("Views…", ""));
      for (const [name, q] of Object.entries(views)) {
        const opt = new Option(name, name);
        opt.dataset.q = q;
        sel.append(opt);
      }
      sel.value = keep in views ? keep : "";
    } catch (err) { /* no views */ }
  }

  $("views").addEventListener("change", (ev) => {
    const opt = ev.target.selectedOptions[0];
    if (!opt || !opt.value) return;
    const name = opt.value;
    location.hash = opt.dataset.q;
    setTimeout(() => { $("views").value = name; }, 300);
  });

  $("save-view").addEventListener("click", () => {
    $("view-name").value = $("views").value || "";
    $("view-dialog").showModal();
  });

  $("view-dialog").addEventListener("close", async () => {
    const action = $("view-dialog").returnValue;
    const name = $("view-name").value.trim();
    if (!name || (action !== "save" && action !== "delete")) return;
    const url = "/api/views/" + encodeURIComponent(name);
    const r = action === "save"
      ? await fetch(url, { method: "PUT", headers: HEADERS, body: JSON.stringify({ q: hashQuery().toString() }) })
      : await fetch(url, { method: "DELETE", headers: HEADERS });
    if (!r.ok) {
      toast({ type: "error", title: "View not saved", detail: await r.text() });
      return;
    }
    await loadViews(action === "save" ? name : "");
  });

  /* -------------------------------------------------------------- export */

  function exportQuery() {
    const q = hashQuery();
    q.set("w", $("f-window").value);  // always explicit: a list must not depend on a default
    return q;
  }

  function refreshExportLinks() {
    const q = exportQuery().toString();
    $("export-csv").href = "/api/export/events.csv?" + q;
    $("export-json").href = "/api/export/events.json?" + q;
    $("export-jsonl").href = "/api/export/events.jsonl?" + q;
    $("export-ips").href = "/api/export/ips.txt?" + q;
  }

  // The Investigate menu: the views that open in their own window.
  $("tools").addEventListener("click", (ev) => {
    ev.stopPropagation();
    const menu = $("tools-menu");
    menu.hidden = !menu.hidden;
    $("tools").setAttribute("aria-expanded", String(!menu.hidden));
  });
  $("tools-menu").addEventListener("click", () => {
    $("tools-menu").hidden = true;
    $("tools").setAttribute("aria-expanded", "false");
  });
  document.addEventListener("click", (ev) => {
    if (!$("tools-menu").hidden && !ev.target.closest("#tools-menu, #tools")) {
      $("tools-menu").hidden = true;
      $("tools").setAttribute("aria-expanded", "false");
    }
  });

  // Filter sections fold away; each says how many of its settings differ from the default,
  // and a section with active settings stays open.
  function controlActive(el) {
    if (el.type === "checkbox") return el.closest(".checks") ? !el.checked : el.checked !== el.defaultChecked;
    if (el.tagName === "SELECT") {
      const def = [...el.options].findIndex((o) => o.defaultSelected);
      return el.selectedIndex !== Math.max(0, def);
    }
    if (el.type === "button" || el.type === "submit") return false;
    return el.value !== el.defaultValue;
  }
  let folded = {};
  try { folded = JSON.parse(localStorage.getItem("flensburg.folded") || "{}"); } catch (err) { folded = {}; }
  const OPEN_BY_DEFAULT = new Set(["Window", "Antennas", "Record kinds", "IoC lists"]);
  const filterSections = [];
  for (const fs of document.querySelectorAll("#filters fieldset")) {
    const legend = fs.querySelector("legend");
    if (!legend) continue;
    const name = legend.textContent.trim();
    const n = Object.assign(document.createElement("span"), { className: "count" });
    legend.append(" ", n);
    legend.tabIndex = 0;
    legend.setAttribute("role", "button");
    const toggle = () => {
      fs.classList.toggle("folded");
      folded[name] = fs.classList.contains("folded");
      try { localStorage.setItem("flensburg.folded", JSON.stringify(folded)); } catch (err) { /* fine */ }
    };
    legend.addEventListener("click", toggle);
    legend.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); toggle(); } });
    if (name in folded ? folded[name] : !OPEN_BY_DEFAULT.has(name)) fs.classList.add("folded");
    filterSections.push({ fs, n });
  }
  function updateFilterCounts() {
    let total = 0;
    for (const { fs, n } of filterSections) {
      const count = [...fs.querySelectorAll("input, select")].filter(controlActive).length;
      total += count;
      n.textContent = count ? String(count) : "";
      if (count) fs.classList.remove("folded");
      fs.classList.toggle("active", count > 0);
    }
    $("filters-active").textContent = total ? `${total} active` : "";
  }

  $("export").addEventListener("click", () => {
    const menu = $("export-menu");
    refreshExportLinks();
    menu.hidden = !menu.hidden;
    $("export").setAttribute("aria-expanded", String(!menu.hidden));
  });
  document.addEventListener("click", (ev) => {
    if (!ev.target.closest(".menu")) {
      $("export-menu").hidden = true;
      $("export").setAttribute("aria-expanded", "false");
    }
  });
  $("copy-ips").addEventListener("click", async () => {
    const q = exportQuery();
    const view = $("views").value;
    let url;
    if (view) url = `${location.origin}/api/export/ips.txt?view=${encodeURIComponent(view)}`;
    else url = `${location.origin}/api/export/ips.txt?${q}`;
    if (state.status && state.status.export_token) url += "&token=YOUR-TOKEN";
    try {
      await navigator.clipboard.writeText(url);
      toast({ type: "info", title: "Address list URL copied", detail: url });
    } catch (err) {
      toast({ type: "info", title: "Address list URL", detail: url });
    }
  });

  /* ------------------------------------------------------ squelch and audio */


  function passesSquelch(e, f) {
    const n = ipCount.get(e.ip) || 0;
    if (f.minn && n < f.minn) return false;
    if (f.maxn && n > f.maxn) return false;
    return true;
  }

  function showSquelch() {
    const n = SQUELCH_STEPS[+$("squelch").value];
    const inv = $("squelch-inv").getAttribute("aria-pressed") === "true";
    $("squelch-v").textContent = n ? `${inv ? "≤" : "≥"}${n}` : "off";
    $("squelch").classList.toggle("on", n > 0);
  }

  function setSquelch() {
    const n = SQUELCH_STEPS[+$("squelch").value];
    const inv = $("squelch-inv").getAttribute("aria-pressed") === "true";
    $("f-minn").value = n && !inv ? String(n) : "";
    $("f-maxn").value = n && inv ? String(n) : "";
    showSquelch();
    filtersChanged();
  }

  // Keep the slider in step when the filters change some other way (hash, views, reset).
  function syncSquelch() {
    const minn = +$("f-minn").value || 0, maxn = +$("f-maxn").value || 0;
    const inv = !minn && maxn > 0;
    const n = inv ? maxn : minn;
    const step = SQUELCH_STEPS.indexOf(n);
    $("squelch").value = String(step >= 0 ? step : 0);
    $("squelch-inv").setAttribute("aria-pressed", String(inv));
    showSquelch();
  }

  $("squelch").addEventListener("input", setSquelch);
  $("squelch-inv").addEventListener("click", (ev) => {
    const b = ev.currentTarget;
    b.setAttribute("aria-pressed", String(b.getAttribute("aria-pressed") !== "true"));
    setSquelch();
  });
  for (const id of ["f-minn", "f-maxn"]) $(id).addEventListener("change", syncSquelch);

  function startAudio() {
    if (audio.ctx) { audio.ctx.resume(); return; }
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) { toast({ type: "info", title: "Audio", detail: "This browser has no Web Audio." }); return; }
    const ctx = new Ctx();
    const master = ctx.createGain();
    master.gain.value = +$("audio-vol").value / 100;
    master.connect(ctx.destination);
    Object.assign(audio, { ctx, master });
  }

  function portFreq(port) {
    // Low ports low, high ports high, on a semitone scale from 110 Hz to about 3.5 kHz.
    const x = Math.log2((port || 0) + 1) / 16;
    const semis = Math.round(x * 60);
    return 110 * Math.pow(2, semis / 12);
  }

  function sound(e) {
    const ctx = audio.ctx;
    if (!ctx || ctx.state !== "running") return;
    const now = ctx.currentTime;
    audio.tokens = Math.min(25, audio.tokens + (now - audio.last) * 25);
    audio.last = now;
    // Past about 25 notes a second the rest stay silent, except what stands out.
    if (audio.tokens < 1 && (e.iv || 0) < 2) return;
    audio.tokens = Math.max(0, audio.tokens - 1);
    const v = VOICES[e.k];
    if (!v) return;
    const listed = e.i && e.i.length;
    let freq = portFreq(e.dp) * (v.octave ? Math.pow(2, v.octave) : 1);
    const pan = ctx.createStereoPanner ? ctx.createStereoPanner() : null;
    if (pan) pan.pan.value = e.g && typeof e.g.lon === "number" ? Math.max(-1, Math.min(1, e.g.lon / 180)) : 0;
    const out = pan || audio.master;
    if (pan) pan.connect(audio.master);
    const notes = e.ex && e.ex.length ? [freq, freq * 1.5] : [freq];
    notes.forEach((f, i) => {
      const osc = ctx.createOscillator();
      const g = ctx.createGain();
      const start = now + i * 0.07;
      osc.type = v.wave;
      osc.frequency.value = f;
      g.gain.setValueAtTime(0, start);
      g.gain.linearRampToValueAtTime(v.gain * (listed ? 1.6 : 1), start + 0.005);
      g.gain.exponentialRampToValueAtTime(0.0001, start + v.len);
      osc.connect(g).connect(out);
      osc.start(start);
      osc.stop(start + v.len + 0.02);
    });
  }

  $("audio").addEventListener("click", (ev) => {
    audio.on = !audio.on;
    ev.currentTarget.setAttribute("aria-pressed", String(audio.on));
    if (audio.on) startAudio();
    else if (audio.ctx) audio.ctx.suspend();
  });
  $("audio-vol").addEventListener("input", () => {
    if (audio.master) audio.master.gain.setTargetAtTime(+$("audio-vol").value / 100, audio.ctx.currentTime, 0.05);
  });

  /* -------------------------------------------------------------- stream */

  function connect() {
    const params = new URLSearchParams({ backlog: String(BACKLOG) });
    if (state.lastId) params.set("after", state.lastId);
    const es = new EventSource("/api/stream?" + params);
    es.addEventListener("batch", (m) => {
      try { ingest(JSON.parse(m.data)); } catch (err) { /* ignore a malformed batch */ }
    });
    es.addEventListener("alert", (m) => {
      try {
        const list = JSON.parse(m.data);
        const live = state.alertsLoaded;
        addAlerts(list, live);
      } catch (err) { /* ignore */ }
    });
    es.addEventListener("skipped", (m) => {
      state.skipped += +m.data || 0;
      $("m-skipped").textContent = state.skipped.toLocaleString();
    });
    es.onopen = () => { setTimeout(() => { state.alertsLoaded = true; }, 3000); };
    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED) {
        es.close();
        setTimeout(connect, 5000);
      }
    };
  }

  /* -------------------------------------------------------------- status */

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
      state.status = st;
      for (const a of st.antennas) knowAntenna(a.name, a.lat, a.lon);
      renderLegend();
      if (!state.filters) { loadFromHash(); state.filters = readFilters(); }
      for (const f of st.ioc) addCheck($("f-iocfeeds"), f.name, false);
      drawAntennas();
      const box = $("antennas");
      box.replaceChildren(...st.antennas.map((a) => {
        const span = document.createElement("span");
        span.className = "antenna";
        span.title = a.connected ? `connected, ${a.records} records` : (a.last_error || "not connected");
        const led = document.createElement("span");
        led.className = "led" + (a.connected ? " on" : "");
        const sw = document.createElement("span");
        sw.className = "swatch";
        sw.style.background = antennaColor(a.name);
        span.append(led, sw, a.name);
        return span;
      }));
      fillKv($("st-blocked"), (st.blocked || []).length
        ? st.blocked.map((b) => [b.label, `${b.sources} source${b.sources > 1 ? "s" : ""}, ${b.repeats.toLocaleString()} times`])
        : [["—", "nothing stuck right now"]]);
      fillKv($("st-antennas"), st.antennas.flatMap((a) => [
        [a.name, a.connected ? "connected" : "not connected", a.connected ? "" : "bad"],
        ["  records", `${a.records.toLocaleString()} (last #${a.last_seq ?? "-"})`],
        ...(a.last_error ? [["  last error", a.last_error, "bad"]] : []),
      ]));
      fillKv($("st-ioc"), st.ioc.flatMap((f) => [
        [f.name, `${f.entries.toLocaleString()} entries, ${age(f.updated)}`, f.error ? "bad" : ""],
        ...(f.min_score ? [["  listed from", `score ${f.min_score}`]] : []),
        ...(f.error ? [["  error", f.error, "bad"]] : []),
        ...(f.license ? [["  terms", f.license]] : []),
      ]));
      const rs = st.research || {};
      fillKv($("st-research"), rs.enabled ? [
        ["list", `${(rs.entries || 0).toLocaleString()} networks, ${rs.organisations || 0} organisations, ${age(rs.updated)}`, rs.error ? "bad" : ""],
        ...(rs.error ? [["error", rs.error, "bad"]] : []),
        ["terms", rs.license],
      ] : [["list", "switched off"]]);
      const cl = st.cloud || {};
      const tor = st.tor || {};
      fillKv($("st-nets"), [
        ...Object.entries(cl.providers || {}).map(([n, c]) => [n, c ? `${c.toLocaleString()} ranges` : "not loaded", c ? "" : "bad"]),
        ...Object.entries(cl.errors || {}).map(([n, e]) => [`  ${n}`, e, "bad"]),
        ["cloud ranges", cl.updated ? age(cl.updated) : "not yet"],
        ["Tor exits", tor.enabled ? `${(tor.exits || 0).toLocaleString()}, ${age(tor.updated)}` : "switched off", tor.error ? "bad" : ""],
        ...(tor.error ? [["  error", tor.error, "bad"]] : []),
        ["URLhaus", st.urlhaus ? "on, from the source profile" : "off (needs lookup.urlhaus_key_file)"],
        ...(() => {
          const m = st.misp || {};
          if (!m.enabled) return [["MISP sightings", "off (misp.enabled)"]];
          return [["MISP sightings", `${(m.sent || 0).toLocaleString()} sent${m.last ? ", last " + age(m.last) : ""}, ${m.pending} waiting`, m.error ? "bad" : ""],
            ...(m.error ? [["  error", m.error, "bad"]] : [])];
        })(),
        ...(() => {
          const v = st.vnc || {};
          const rows = [];
          if (v.recovered_inline || v.recovered_wordlist || v.wordlist || v.skipped) {
            rows.push(["VNC passwords recovered", `${(v.recovered_inline || 0).toLocaleString()} from known, ${(v.recovered_wordlist || 0).toLocaleString()} from the wordlist`]);
          }
          if (v.wordlist) rows.push(["  wordlist", `${v.wordlist.toLocaleString()} words${v.pending ? `, ${v.pending} to try` : ""}`]);
          else if (v.skipped) rows.push(["  wordlist", `${v.skipped.toLocaleString()} words skipped (needs the cryptography package)`, "bad"]);
          return rows;
        })(),
        ...(() => {
          const wl = st.warninglists || {};
          if (!wl.enabled) return [["MISP warninglists", "switched off"]];
          const groups = Object.entries(wl.groups || {}).map(([g, n]) => `${g} ${n.toLocaleString()}`).join(", ");
          const errs = Object.keys(wl.errors || {});
          return [
            ["MISP warninglists", wl.updated ? `${wl.lists} of ${wl.wanted} lists, ${age(wl.updated)}` : "not yet", errs.length ? "bad" : ""],
            ...(groups ? [["  entries", groups]] : []),
            ...(errs.length ? [["  failed", errs.slice(0, 6).join(", ") + (errs.length > 6 ? "…" : ""), "bad"]] : []),
            ["  terms", wl.license || ""],
          ];
        })(),
      ]);
      const kev = st.kev || {};
      fillKv($("st-kev"), kev.enabled ? [
        ["CISA KEV", `${(kev.entries || 0).toLocaleString()} entries, ${age(kev.updated)}`, kev.error ? "bad" : ""],
        ["EPSS", st.epss && st.epss.enabled ? `${st.epss.cves} CVEs scored, ${age(st.epss.updated)}` : "switched off", st.epss && st.epss.error ? "bad" : ""],
        ...(kev.error ? [["error", kev.error, "bad"]] : []),
        ["terms", kev.license],
      ] : [["CISA KEV", "switched off"]]);
      fillKv($("st-geo"), [["database", st.geo.ready ? st.geo.database : "not available", st.geo.ready ? "" : "bad"]]);
      const h = st.history || {};
      fillKv($("st-history"), h.enabled ? [
        ["kept", `${h.hours} h, at most ${h.max_mb} MB`],
        ["size", `${h.mb} MB`],
        ["  started again", h.reset || "", "bad"],
        ["alerts", st.alerts && st.alerts.enabled ? `on, quiet for the first ${st.alerts.warmup_min} min` : "off"],
        ["  not shown", st.alerts && st.alerts.suppressed ? `${st.alerts.suppressed} (more than 10 a minute of one kind)` : ""],
      ] : [["kept", "in memory only"]]);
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
  for (const id of ["f-window", "f-ioc", "f-payload", "f-conn", "f-seen", "f-score", "f-research", "f-net", "f-verdict", "f-tag", "f-minn", "f-maxn", "f-label", "f-exploit", ...TEXT_FIELDS]) {
    $(id).addEventListener("input", filtersChanged);
    $(id).addEventListener("change", filtersChanged);
  }
  $("reset").addEventListener("click", () => {
    history.replaceState(null, "", location.pathname);
    loadFromHash();
    filtersChanged();
  });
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
  function selectTab(name) {
    for (const t of document.querySelectorAll(".tabs button")) {
      const on = t.dataset.tab === name;
      t.setAttribute("aria-selected", String(on));
      $("tab-" + t.dataset.tab).hidden = !on;
    }
    if (name !== "trends") widenTrends(false);
    if (name === "tops") renderTops(matching);
    if (name === "alerts") { state.unseenAlerts = 0; renderAlerts(); }
    if (name === "patterns") loadPatterns();
    if (name === "actors") loadActors();
    if (name === "tarpit") loadTarpit();
    if (name === "trends") loadTrends();
    if (name === "highlights") renderHighlights();
    if (name === "status" && $("st-mirror").children.length <= 1 && !$("st-mirror").dataset.loaded) { $("st-mirror").dataset.loaded = "1"; loadMirror(false); }
  }
  for (const tab of document.querySelectorAll(".tabs button")) {
    tab.addEventListener("click", () => { openPattern = null; selectTab(tab.dataset.tab); });
  }
  window.addEventListener("resize", () => { map.invalidateSize(); sizeCanvases(); rebuild(); });
  window.addEventListener("hashchange", () => { loadFromHash(); filtersChanged(); });

  if (new URLSearchParams(location.search).has("wall")) document.body.classList.add("wall");
  sizeCanvases();
  map.invalidateSize();
  window.addEventListener("load", () => { map.invalidateSize(); sizeCanvases(); });
  loadViews();
  loadNotes();
  loadExploits();
  loadKnowledge();
  setInterval(loadKnowledge, 6 * 3600000);
  setInterval(loadExploits, 3600000);
  pollStatus().then(() => {
    if (!state.filters) { loadFromHash(); state.filters = readFilters(); }
    rebuild();
    connect();
  });
  setInterval(pollStatus, 10000);
})();
