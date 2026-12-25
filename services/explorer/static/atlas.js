/* EpiGraph Explorer — the Atlas, Topics view (phase P3a).
 *
 * One camera over a canvas: regions → themes → claims → a claim's ring,
 * loaded level by level from the /bff/atlas/* routes as the viewer zooms in.
 * The markup is templates/atlas/atlas.html (signed in) or
 * templates/atlas/anon.html (sign-in shell); every URL comes from its
 * data- attributes. CSP is script-src 'self', so nothing is inline. Plain
 * ES2020, no build step. d3 modules (vendored under static/vendor/, ISC)
 * provide the zoom interpolator, easing, packing and the collision pass;
 * small local fallbacks keep the map usable if they fail to load.
 *
 * - Colour: fill comes from a claim's truth value on the region and theme
 *   levels alone (a nested leaf's claims carry none, backlog a4fc9750, and
 *   are drawn grey), through the --atlas-belief-0..6 tokens in atlas.css; no belief figure is read.
 * - Level of detail: a region, theme or claim fetches its children once its
 *   screen radius reaches a third of the view; a failed level keeps its
 *   parent drawn with a retry chip, and the map never goes blank.
 * - Accessibility: the canvas is an image; the panel lists every child of
 *   the selection as buttons, and search reaches any claim, so keyboard
 *   users never need the canvas.
 * - Deep links: selecting a claim writes #c-<32 hex> with replaceState;
 *   #t-… prototype links are resolved here, through a claim key only.
 *   #tc-<32 hex> opens a claim in its theme's Timeline and #xc-<32 hex> the
 *   source of a claim in its theme's Sources, on the picked map when there
 *   is a map list; where those views are not offered, both open the claim on
 *   the map.
 * - Nested levels (backlog W11): below a theme, when the page carries
 *   data-atlas-maps (contract atlas_maps v1: the maps the viewer may pick,
 *   each with its own level URL and each theme's name, count and root level
 *   per hierarchy on that map), a theme opens onto its nested group levels
 *   and leaf subgraphs (contract atlas_level v1), drawn in the same world
 *   inside the theme's circle, at their precomputed positions with no client
 *   simulation. Every level request names the map, the hierarchy and the
 *   level. The rules (flow styles, switch, placement, addressing) live in
 *   atlas_nested.js. Without the attribute themes behave as before.
 * - Sources and Timeline (P3b, P3c): a theme's panel offers its sources
 *   (data-sources-url: papers with authors and DOI, agents with the people
 *   they filed for, web domains)
 *   and its timeline (data-timeline-url: its claims by filing date, with
 *   arcs between linked claims, zoomed and panned with buttons, on one lane
 *   or one per source from data-timeline-sources-url), drawn in the panel as
 *   lists and SVG lanes built with createElementNS. With a map list every
 *   such read names the picked map (pickedMap), so both show what that map
 *   draws in the theme. The rules live in atlas_views.js.
 * - Safety: untrusted strings reach the DOM only through textContent or
 *   setAttribute on non-URL attributes. Local URLs from data must pass
 *   localPath; the only external link is a DOI that passes doiHref. No
 *   string is ever evaluated as code or parsed as markup (tests/atlas.rs
 *   pins this).
 */
(function () {
  'use strict';

  const root = document.getElementById('atlas');
  if (!root) return;

  const HASH_KEY = /^#(?:c|t|tc|xc)-[0-9a-f-]{8,36}$/;
  const UUID_RE = /^[0-9a-f-]{32,36}$/i;
  const DOI_RE = /^https:\/\/doi\.org\/[A-Za-z0-9\-._~/:;()%]+$/;

  /** A same-origin path from the BFF, or null (never a scheme or //host). */
  function localPath(value) {
    if (typeof value !== 'string' || value.length === 0) return null;
    if (value.charAt(0) !== '/') return null;
    const second = value.charAt(1);
    if (second === '/' || second === '\\') return null;
    return value;
  }

  /** The one external link the Atlas renders: a doi.org URL. */
  function doiHref(value) {
    return typeof value === 'string' && DOI_RE.test(value) ? value : null;
  }

  /** A UUID from data, checked before it goes into a URL. */
  function uuid(value) {
    return typeof value === 'string' && UUID_RE.test(value) ? value : null;
  }

  function simple(id) {
    return String(id).replace(/-/g, '').toLowerCase();
  }

  function num(v) {
    return typeof v === 'number' && Number.isFinite(v) ? v : null;
  }

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }

  function button(cls, text, onClick) {
    const b = el('button', cls, text);
    b.type = 'button';
    b.addEventListener('click', onClick);
    return b;
  }

  function link(href, text, cls) {
    const a = el('a', cls, text);
    const p = localPath(href);
    if (p) a.setAttribute('href', p);
    return a;
  }

  /**
   * Copy the deep-link hash into a sign-in link's return_to, so the viewer
   * lands on the same claim after signing in. The server never sees the
   * fragment, so only the client can carry it.
   */
  function carryHash(a, base) {
    if (!a) return;
    const href = localPath(base || a.getAttribute('href'));
    if (!href) return;
    const url = new URL(href, location.origin);
    const back = url.searchParams.get('return_to');
    if (back && back.indexOf('#') === -1 && HASH_KEY.test(location.hash)) {
      url.searchParams.set('return_to', back + location.hash);
    }
    a.setAttribute('href', url.pathname + url.search);
  }

  if (root.getAttribute('data-atlas-mode') === 'anon') {
    const signin = document.querySelector('[data-role="atlas-signin"]');
    const base = signin ? signin.getAttribute('href') : null;
    carryHash(signin, base);
    window.addEventListener('hashchange', () => carryHash(signin, base));
    return;
  }

  // ---- configuration -------------------------------------------------------

  const cfg = {};
  for (const [key, attr] of [
    ['layout', 'data-layout-url'],
    ['themeClaims', 'data-theme-claims-prefix'],
    ['claim', 'data-claim-prefix'],
    ['links', 'data-links-url'],
    ['search', 'data-search-url'],
    ['resolve', 'data-resolve-prefix'],
    ['themes', 'data-themes-url'],
    ['login', 'data-login-url'],
    ['atlas', 'data-atlas-url'],
    ['sources', 'data-sources-url'],
    ['timeline', 'data-timeline-url'],
    ['laneSources', 'data-timeline-sources-url'],
  ]) {
    cfg[key] = localPath(root.getAttribute(attr));
  }
  const MODE = root.getAttribute('data-atlas-mode');
  const PREVIEW = MODE === 'preview';
  cfg.claimPage = localPath(root.getAttribute('data-claim-page-prefix'));
  const NESTED = window.AtlasNested || null;
  const VIEWS = window.AtlasViews || null;
  // A prefix, not a path: <this><map key>/<hierarchy>/<claim id>.
  cfg.claimLeaf = NESTED ? NESTED.localPrefix(root.getAttribute('data-atlas-claim-leaf-url')) : null;

  const q = (role) => root.querySelector('[data-role="' + role + '"]');
  const dom = {
    stage: q('stage'),
    canvas: q('canvas'),
    notice: q('notice'),
    caption: q('caption'),
    crumbs: q('crumbs'),
    structure: q('structure'),
    inTheme: q('in-theme'),
    panelTitle: q('panel-title'),
    panelStatus: q('panel-status'),
    panelBody: q('panel-body'),
    searchForm: q('search-form'),
    input: document.getElementById('atlas-q'),
    results: document.getElementById('atlas-results'),
    mapPicker: q('map-picker'),
    mapSelect: q('map'),
    switchBox: q('hierarchy-switch'),
    switchButtons: Array.from(root.querySelectorAll('[data-role="hierarchy"]')),
    leafLegend: q('leaf-legend'),
    themeDashKey: q('theme-dash-key'),
  };
  if (!dom.canvas || !dom.stage || (!cfg.layout && !PREVIEW)) return;
  const ctx = dom.canvas.getContext('2d');

  const d3 = window.d3 || {};
  const media = (mq) => (window.matchMedia ? window.matchMedia(mq) : null);
  const reducedMotion = media('(prefers-reduced-motion: reduce)');
  const darkScheme = media('(prefers-color-scheme: dark)');
  const motionOK = () => !(reducedMotion && reducedMotion.matches);

  // ---- constants -----------------------------------------------------------

  const WORLD = 1000;
  const GOLDEN = 2.39996;
  const MAX_DRAWN = 2000;
  const MIN_CLAIM_PX = 1.5;
  const MAX_IN_FLIGHT = 4;
  const SEARCH_DEBOUNCE_MS = 250;
  const SETTLE_MS = 150;
  const FIND_PAGES = 3;
  const RIM_PARTNERS = 3;
  const LEVEL_CACHE = 256;
  /** A leaf draws its edges and flows once it is this share of the view. */
  const LEAF_DETAIL = 0.25;

  // ---- fetching ------------------------------------------------------------

  let inFlight = 0;
  const waiting = [];

  function acquire() {
    if (inFlight < MAX_IN_FLIGHT) {
      inFlight += 1;
      return Promise.resolve();
    }
    return new Promise((resolve) => waiting.push(resolve));
  }

  function release() {
    const next = waiting.shift();
    if (next) next();
    else inFlight -= 1;
  }

  class FetchError extends Error {
    constructor(status, kind, message) {
      super(message);
      this.status = status;
      this.kind = kind;
    }
  }

  /** GET a /bff/atlas URL as JSON; a non-2xx answer throws its message. */
  async function getJSON(url, signal) {
    const path = localPath(url);
    if (!path) throw new FetchError(0, 'bad_url', 'That link is not valid.');
    await acquire();
    try {
      const resp = await fetch(path, {
        credentials: 'same-origin',
        headers: { Accept: 'application/json' },
        signal,
      });
      let body = null;
      try {
        body = await resp.json();
      } catch (e) {
        body = null;
      }
      if (resp.status === 401) {
        sessionExpired();
        throw new FetchError(401, 'unauthorized', 'Your session has expired.');
      }
      if (!resp.ok) {
        const message =
          body && typeof body.message === 'string'
            ? body.message
            : 'The Atlas could not load this.';
        throw new FetchError(resp.status, body && body.error, message);
      }
      return body;
    } finally {
      release();
    }
  }

  function withQuery(base, params) {
    const url = new URL(base, location.origin);
    for (const [k, v] of Object.entries(params)) {
      if (v !== null && v !== undefined && v !== '') url.searchParams.set(k, String(v));
    }
    return url.pathname + url.search;
  }

  const aborts = {};
  /** One AbortController per view: starting a view cancels its last fetch. */
  function signalFor(view) {
    if (aborts[view]) aborts[view].abort();
    aborts[view] = new AbortController();
    return aborts[view].signal;
  }

  const isAbort = (e) => e && e.name === 'AbortError';

  // ---- colours -------------------------------------------------------------

  let colours = {};
  function readColours() {
    const cs = getComputedStyle(document.documentElement);
    const tok = (n) => cs.getPropertyValue(n).trim();
    colours = {
      stage: tok('--atlas-stage') || '#fbfbf9',
      region: tok('--atlas-region') || '#eef0ec',
      theme: tok('--atlas-theme') || '#f4f5f1',
      outline: tok('--atlas-outline') || '#5b6167',
      label: tok('--atlas-label') || '#1d1f21',
      muted: tok('--atlas-muted') || '#8a9096',
      critical: tok('--atlas-critical') || tok('--refute') || '#b3473a',
      accent: tok('--atlas-accent') || tok('--accent') || '#2d5f8a',
      none: tok('--atlas-belief-none') || '#a9adb1',
      ramp: [0, 1, 2, 3, 4, 5, 6].map((i) => tok('--atlas-belief-' + i) || '#7c9fc0'),
    };
  }

  function fillFor(truth) {
    const t = num(truth);
    if (t === null) return colours.none;
    return colours.ramp[Math.max(0, Math.min(6, Math.round(6 * t)))];
  }

  // ---- d3 with local fallbacks --------------------------------------------

  function interpolateZoom(a, b) {
    if (typeof d3.interpolateZoom === 'function') return d3.interpolateZoom(a, b);
    const f = (t) => [
      a[0] + (b[0] - a[0]) * t,
      a[1] + (b[1] - a[1]) * t,
      a[2] * Math.pow(b[2] / a[2], t),
    ];
    f.duration = 900;
    return f;
  }

  function ease(t) {
    if (typeof d3.easeCubicInOut === 'function') return d3.easeCubicInOut(t);
    return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
  }

  /**
   * The size a node is laid out by: the layout route's count, kept when the
   * picked map renames or recounts a theme, so the map never moves a circle.
   */
  function layoutSize(d) {
    return Math.max(1, (d.layoutValue !== undefined ? d.layoutValue : d.value) || 1);
  }

  /** Circles `{r}` packed inside a circle of radius `R` round (cx, cy). */
  function packInto(items, cx, cy, R) {
    if (items.length === 0) return;
    if (typeof d3.pack === 'function' && typeof d3.hierarchy === 'function') {
      const size = 2 * R;
      const h = d3
        .hierarchy({ children: items })
        .sum((d) => (d.children ? 0 : layoutSize(d)));
      d3.pack().size([size, size]).padding(size / 150)(h);
      for (const leaf of h.leaves()) {
        leaf.data.x = cx - R + leaf.x;
        leaf.data.y = cy - R + leaf.y;
        leaf.data.r = leaf.r;
      }
      return;
    }
    // Fallback: a sunflower spiral, area by value.
    const total = items.reduce((s, d) => s + layoutSize(d), 0);
    items.forEach((d, i) => {
      const share = layoutSize(d) / total;
      d.r = R * Math.sqrt(share) * 0.7;
      const rho = 0.8 * R * Math.sqrt((i + 0.5) / items.length);
      d.x = cx + rho * Math.cos(i * GOLDEN);
      d.y = cy + rho * Math.sin(i * GOLDEN);
    });
  }

  /** The client-side collision pass: targets kept, overlaps pushed apart. */
  function collide(items, pad, centre) {
    if (items.length < 2 || typeof d3.forceSimulation !== 'function') return;
    const sim = d3
      .forceSimulation(items.map((d) => ({ x: d.x, y: d.y, tx: d.x, ty: d.y, r: d.r, ref: d })))
      .force('x', d3.forceX((d) => d.tx).strength(0.3))
      .force('y', d3.forceY((d) => d.ty).strength(0.3))
      .force('collide', d3.forceCollide((d) => d.r + pad));
    if (centre && typeof d3.forceRadial === 'function') {
      sim.force('radial', d3.forceRadial(0, centre.x, centre.y).strength(0.02));
    }
    sim.stop().tick(120);
    for (const n of sim.nodes()) {
      n.ref.x = n.x;
      n.ref.y = n.y;
    }
  }

  function hashAngle(id) {
    let h = 2166136261;
    for (const c of String(id)) {
      h ^= c.charCodeAt(0);
      h = Math.imul(h, 16777619);
    }
    return ((h >>> 0) / 4294967296) * 2 * Math.PI;
  }

  // ---- scene ---------------------------------------------------------------

  function makeNode(kind, props) {
    return Object.assign(
      {
        kind,
        id: null,
        key: null,
        label: '',
        x: 0,
        y: 0,
        r: 1,
        value: 0,
        truth: null,
        contested: false,
        parent: null,
        children: null,
        state: 'idle',
        error: null,
        next: null,
        links: [],
        data: null,
      },
      props,
    );
  }

  const S = {
    mode: 'layout',
    run: null,
    scale: 1,
    structure: false,
    root: null,
    regionsById: new Map(),
    themesById: new Map(),
    selected: null,
    ring: null,
    rim: [],
    cam: { cx: 0, cy: 0, k: 1 },
    width: 1,
    height: 1,
    drawn: [],
    curves: [],
    flight: null,
    dirty: false,
    settleTimer: null,
    themeDirectory: null,
  };

  function V() {
    return Math.max(1, Math.min(S.width, S.height));
  }

  function toScreen(x, y) {
    return [(x - S.cam.cx) * S.cam.k + S.width / 2, (y - S.cam.cy) * S.cam.k + S.height / 2];
  }

  function toWorld(sx, sy) {
    return [(sx - S.width / 2) / S.cam.k + S.cam.cx, (sy - S.height / 2) / S.cam.k + S.cam.cy];
  }

  function kBounds() {
    const rootK = S.root ? V() / (2.2 * S.root.r) : 1;
    const base = (V() / 2.2) * 8;
    // Nested levels go deeper than claims do: room to frame the smallest one.
    return [rootK / 2, NESTED && NS.minR < Infinity ? NESTED.maxZoom(base, NS.minR, V()) : base];
  }

  function clampK(k) {
    const [lo, hi] = kBounds();
    return Math.max(lo, Math.min(hi, k));
  }

  function redraw() {
    if (S.dirty) return;
    S.dirty = true;
    requestAnimationFrame(frame);
  }

  /** Kept in front of every notice while a view link falls back to the map. */
  let noticeLead = '';

  function setNotice(text) {
    if (!dom.notice) return;
    const words = [noticeLead, text].filter(Boolean).join(' ');
    dom.notice.textContent = words;
    dom.notice.hidden = !words;
  }

  function setCaption(text) {
    if (!dom.caption) return;
    dom.caption.textContent = text || '';
    dom.caption.hidden = !text;
  }

  function resetScene() {
    S.root = null;
    S.regionsById = new Map();
    S.themesById = new Map();
    S.selected = null;
    S.ring = null;
    S.rim = [];
    S.flight = null;
  }

  function boundingRoot(children) {
    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    for (const c of children) {
      minX = Math.min(minX, c.x - c.r);
      minY = Math.min(minY, c.y - c.r);
      maxX = Math.max(maxX, c.x + c.r);
      maxY = Math.max(maxY, c.y + c.r);
    }
    if (!Number.isFinite(minX)) return { x: 0, y: 0, r: WORLD / 2 };
    const x = (minX + maxX) / 2;
    const y = (minY + maxY) / 2;
    let r = 1;
    for (const c of children) r = Math.max(r, Math.hypot(c.x - x, c.y - y) + c.r);
    return { x, y, r };
  }

  // ---- loading levels ------------------------------------------------------

  /** Load the top level; `follow` then follows the page's #c- hash. */
  async function loadTop(runPin, follow = true) {
    resetScene();
    setNotice('');
    setPanelStatus('Loading the map…');
    const url = withQuery(cfg.layout, {
      run: runPin ? uuid(runPin) : null,
      structure: S.structure ? '1' : null,
    });
    let body;
    try {
      body = await getJSON(url, signalFor('top'));
    } catch (e) {
      if (isAbort(e) || e.status === 401) return;
      if (e.status === 404 && runPin) return loadTop(null, follow);
      setPanelStatus('');
      showPanelError('The map could not load. ' + e.message, () => loadTop(null));
      return;
    }
    if (body.mode === 'packed') buildPacked(body);
    else buildTop(body);
    fitRoot(false);
    showNodePanel(S.root);
    setPanelStatus('');
    redraw();
    if (follow) await followHash();
  }

  function buildTop(body) {
    S.mode = 'layout';
    S.run = body.run ? uuid(body.run.run_id) : null;
    const extent = num(body.run && body.run.extent) || WORLD;
    S.scale = WORLD / extent;
    const regions = [];
    for (const r of body.regions || []) {
      const id = uuid(r.id);
      if (!id) continue;
      const n = makeNode('region', {
        id,
        label: r.label || '',
        x: (num(r.x) || 0) * S.scale,
        y: (num(r.y) || 0) * S.scale,
        r: Math.max(1, (num(r.r) || 1) * S.scale),
        value: num(r.member_count) || 0,
        themeCount: num(r.theme_count) || 0,
      });
      regions.push(n);
      S.regionsById.set(id, n);
    }
    collide(regions, 4, null);
    const unplaced = num(body.unplaced_theme_count) || 0;
    if (unplaced > 0) {
      const b = boundingRoot(regions);
      const maxR = regions.reduce((m, n) => Math.max(m, n.r), WORLD / 10);
      regions.push(
        makeNode('unplaced', {
          id: 'unplaced',
          label: 'Not on the map',
          x: b.x + b.r + maxR,
          y: b.y + b.r - maxR,
          r: maxR * 0.8,
          themeCount: unplaced,
        }),
      );
    }
    const box = boundingRoot(regions);
    S.root = makeNode('root', {
      label: 'All regions',
      x: box.x,
      y: box.y,
      r: box.r,
      children: regions,
      state: 'ok',
      links: (body.links || []).filter((l) => uuid(l.a) && uuid(l.b)),
      next: body.next && body.next.links ? body.next.links : null,
    });
    for (const c of regions) c.parent = S.root;
    setNotice(body.notice || '');
  }

  function buildPacked(body) {
    S.mode = 'packed';
    S.run = null;
    S.scale = 1;
    const root = S.root || makeNode('root', { label: 'All themes', x: 0, y: 0, r: WORLD / 2, children: [], state: 'ok' });
    for (const t of body.themes || []) {
      const id = uuid(t.id);
      if (!id || S.themesById.has(id)) continue;
      const n = makeNode('theme', { id, label: t.label || '', value: num(t.member_count) || 0, parent: root });
      root.children.push(n);
      S.themesById.set(id, n);
    }
    packInto(root.children, 0, 0, WORLD / 2);
    for (const t of root.children) applyMapToTheme(t);
    root.next = body.next || null;
    S.root = root;
    setNotice(body.notice || 'There is no layout run yet, so positions carry no meaning.');
  }

  async function morePacked() {
    if (!S.root || !S.root.next) return;
    try {
      const body = await getJSON(withQuery(cfg.layout, { after: S.root.next, structure: S.structure ? '1' : null }), signalFor('top'));
      if (body.mode === 'packed') buildPacked(body);
      if (!viewOpen) showNodePanel(S.root);
      redraw();
    } catch (e) {
      if (!isAbort(e)) setPanelStatus(e.message);
    }
  }

  function regionQuery(node, extra) {
    return withQuery(
      cfg.layout,
      Object.assign(
        {
          region: node.kind === 'unplaced' ? 'unplaced' : node.id,
          run: S.run,
          structure: S.structure ? '1' : null,
        },
        extra || {},
      ),
    );
  }

  async function loadRegion(node, more) {
    if (node.state === 'loading') return;
    node.state = 'loading';
    redraw();
    let body;
    try {
      body = await getJSON(regionQuery(node, more ? { themes_after: node.next } : null));
    } catch (e) {
      node.state = 'error';
      node.error = e.message;
      if (e.status === 404 && S.run) {
        // The pinned map version is gone: start again from the latest.
        loadTop(null);
        return;
      }
      redrawPanel(node);
      redraw();
      return;
    }
    if (body.mode === 'packed') {
      loadTop(null);
      return;
    }
    const themes = more ? node.children || [] : [];
    for (const t of body.themes || []) {
      const id = uuid(t.id);
      if (!id || themes.some((x) => x.id === id)) continue;
      const n = makeNode('theme', {
        id,
        label: t.label || '',
        value: num(t.member_count) || 0,
        placement: t.placement,
        sx: num(t.x),
        sy: num(t.y),
        parent: node,
      });
      themes.push(n);
      S.themesById.set(id, n);
    }
    placeThemes(node, themes);
    for (const t of themes) applyMapToTheme(t);
    node.children = themes;
    node.links = (more ? node.links : []).concat((body.links || []).filter((l) => uuid(l.a) && uuid(l.b)));
    node.next = body.next && body.next.themes ? body.next.themes : null;
    node.state = 'ok';
    node.error = null;
    redrawPanel(node);
    redraw();
  }

  function placeThemes(region, themes) {
    if (region.kind === 'unplaced') {
      packInto(themes, region.x, region.y, region.r * 0.95);
      return;
    }
    const total = themes.reduce((s, t) => s + layoutSize(t), 0) || 1;
    for (const t of themes) {
      t.r = region.r * Math.sqrt(layoutSize(t) / total) * 0.9;
      if (t.sx !== null && t.sy !== null && t.placement === 'shared') {
        t.x = t.sx * S.scale;
        t.y = t.sy * S.scale;
      } else {
        const a = hashAngle(t.id);
        t.x = region.x + 0.6 * region.r * Math.cos(a);
        t.y = region.y + 0.6 * region.r * Math.sin(a);
      }
    }
    collide(themes, region.r / 100, { x: region.x, y: region.y });
  }

  async function loadTheme(node, more) {
    if (node.state === 'loading') return;
    // With a map list, a theme opens onto the picked map's levels or onto
    // nothing; never onto the viewer's own claim list (themeOpens).
    if (NESTED && NESTED.themeOpens(NS.on, NS.map, node.id) !== 'claims') {
      if (!more) loadNestedTheme(node);
      return;
    }
    if (more && !node.next) return;
    node.state = 'loading';
    redraw();
    const url = withQuery(cfg.themeClaims + encodeURIComponent(node.id) + '/claims', {
      after: more ? node.next : null,
    });
    let body;
    try {
      body = await getJSON(url);
    } catch (e) {
      node.state = 'error';
      node.error = e.message;
      redrawPanel(node);
      redraw();
      return;
    }
    const claims = more ? node.children || [] : [];
    node.value = num(body.member_count) || node.value;
    for (const c of body.claims || []) {
      const id = uuid(c.id);
      if (!id || claims.some((x) => x.id === id)) continue;
      claims.push(
        makeNode('claim', {
          id,
          key: 'c-' + simple(id),
          label: c.label || '',
          truth: num(c.truth_value),
          rank: num(c.rank) || 0,
          href: localPath(c.href),
          parent: node,
        }),
      );
    }
    placeClaims(node, claims);
    node.children = claims;
    node.next = body.next || null;
    node.state = 'ok';
    node.error = null;
    redrawPanel(node);
    redraw();
    if (!more) loadRimMarks(node);
  }

  function placeClaims(theme, claims) {
    const n = Math.max(theme.value, claims.length, 1);
    const r = Math.min((0.75 * theme.r) / Math.sqrt(n), 0.12 * theme.r);
    for (const c of claims) {
      if (c.pinned) continue;
      const rho = 0.92 * theme.r * Math.sqrt((c.rank + 0.5) / n);
      const th = c.rank * GOLDEN;
      c.x = theme.x + rho * Math.cos(th);
      c.y = theme.y + rho * Math.sin(th);
      c.r = Math.max(r, theme.r / 400);
    }
  }

  /** Rim marks: the theme's strongest partners only, each list on its own. */
  async function loadRimMarks(theme) {
    const region = theme.parent;
    if (!region || !region.links) return;
    // Theme-theme links are stored once with a < b, so the opened theme can be
    // either end; a theme_region link always has the theme as a.
    const partners = region.links
      .map((l) => ({
        total: l.total,
        b: l.a === theme.id ? l.b : l.b === theme.id && l.kind !== 'theme_region' ? l.a : null,
      }))
      .filter((p) => p.b)
      .sort((x, y) => (y.total || 0) - (x.total || 0))
      .slice(0, RIM_PARTNERS);
    const signal = signalFor('rim');
    S.rim = S.rim.filter((m) => m.theme !== theme);
    for (const p of partners) {
      const url = withQuery(cfg.links, {
        from: theme.id,
        to: p.b,
        run: S.run,
        structure: S.structure ? '1' : null,
        limit: 200,
      });
      getJSON(url, signal)
        .then((body) => {
          const ids = new Set();
          for (const g of body.groups || []) {
            for (const it of g.items || []) {
              if (it.source) ids.add(it.source.id);
              if (it.target) ids.add(it.target.id);
            }
          }
          for (const c of theme.children || []) {
            if (ids.has(c.id)) S.rim.push({ theme, claim: c, partner: p.b });
          }
          redraw();
        })
        .catch(() => {});
    }
  }

  async function loadClaim(node) {
    if (node.state === 'loading') return;
    node.state = 'loading';
    redraw();
    try {
      const body = await getJSON(cfg.claim + encodeURIComponent(node.id), signalFor('claim'));
      node.data = body;
      node.state = 'ok';
      node.error = null;
      node.contested = Boolean(body.contested && body.contested.status === 'ok' && body.contested.data.contested);
      if (body.claim) node.truth = num(body.claim.truth_value);
      buildRing(node, body);
    } catch (e) {
      if (isAbort(e)) {
        node.state = 'idle';
        return;
      }
      node.state = 'error';
      node.error = e.message;
    }
    redrawPanel(node);
    redraw();
  }

  function buildRing(node, body) {
    const ring = body.ring && body.ring.status === 'ok' ? body.ring.data : null;
    if (!ring) {
      S.ring = { centre: node, inner: [], outer: [] };
      return;
    }
    const inner = [];
    const outer = [];
    const add = (list, n, family, rel) => {
      const id = uuid(n && n.id);
      if (!id || id === node.id || list.some((x) => x.id === id)) return;
      list.push(
        makeNode('ring', {
          id,
          key: 'c-' + simple(id),
          label: n.label || '',
          truth: num(n.truth_value),
          crossTheme: Boolean(n.cross_theme),
          themeLabel: n.theme && n.theme.label ? n.theme.label : null,
          family,
          rel,
          href: localPath(n.href),
          parent: node,
        }),
      );
    };
    if (ring.section) add(inner, ring.section, 'structural', 'section');
    for (const n of (ring.parents && ring.parents.items) || []) add(inner, n, 'structural', 'parent');
    for (const n of (ring.parts && ring.parts.items) || []) add(inner, n, 'structural', 'part');
    for (const e of (ring.edges && ring.edges.items) || []) add(inner, e.neighbor, e.family, e.words);
    for (const n of (ring.siblings && ring.siblings.items) || []) add(outer, n, 'structural', 'sibling');
    const place = (list, radius) => {
      const step = (2 * Math.PI) / Math.max(1, list.length);
      const rr = Math.min(node.r * 0.35, (Math.PI * radius) / Math.max(1, list.length) / 1.2);
      list.forEach((n, i) => {
        n.x = node.x + radius * Math.cos(i * step - Math.PI / 2);
        n.y = node.y + radius * Math.sin(i * step - Math.PI / 2);
        n.r = Math.max(rr, node.r / 50);
      });
    };
    place(inner, 2.4 * node.r);
    place(outer, 3.6 * node.r);
    S.ring = { centre: node, inner, outer };
  }

  /** Children are requested once a node fills about a third of the view. */
  function maybeLoad(node, rs) {
    if (rs < V() / 3 || node.state !== 'idle') return;
    if (node.kind === 'region' || node.kind === 'unplaced') loadRegion(node, false);
    else if (node.kind === 'theme') loadTheme(node, false);
    else if (node.kind === 'claim' && (!S.ring || S.ring.centre !== node)) loadClaim(node);
    else if ((node.kind === 'group' || node.kind === 'leaf') && NESTED && NESTED.shouldLoad(rs, V())) loadNestedNode(node);
  }

  // ---- nested levels (W11) -------------------------------------------------
  //
  // A theme whose map lists a root level opens onto that level's children
  // (groups and leaves), placed in the theme's circle; each child loads its own
  // level once it fills a third of the view. A leaf's nodes sit at their served
  // positions. Every fetched document is kept as it came (atlas_nested.js reads
  // it; nothing here rewrites it), in a small cache keyed by map and level.

  const NS = {
    on: false,
    maps: [],
    map: null,
    hierarchy: 'meaning',
    docs: new Map(),
    /** The fetched documents by the same key as `docs`, once they arrive. */
    resolved: new Map(),
    minR: Infinity,
    animate: false,
    leafShown: false,
    /** Levels attached since the last frame, until it draws them (W12 marks). */
    drawnPending: [],
    /** Levels asked for and not yet drawn (W12 marks). */
    wanted: new Set(),
  };

  // The latency marks (W12): `atlas:want:<level id>` when the viewer needs a
  // level (zoom, switch, link), `atlas:drawn:<kind>:<level id>` after the first
  // frame that draws it, and the stage's `data-atlas-drawn-level`. A level
  // re-attached without being asked for (a breadcrumb ancestor from the cache)
  // gets no drawn mark. They are what scripts/e2e/atlas-latency-browser.mjs
  // times; nothing here reads them. OFF unless the page was opened with
  // `window.__ATLAS_TIMING__ === true` set before this script runs (the
  // browser script sets it with an init script): User Timing marks are never
  // evicted, so a real /atlas session must not accumulate one per level.
  const TIMING = (() => {
    try {
      return window.__ATLAS_TIMING__ === true;
    } catch (e) {
      return false;
    }
  })();

  function markWanted(id) {
    if (!TIMING) return;
    NS.wanted.add(id);
    try {
      performance.mark('atlas:want:' + id);
    } catch (e) {
      /* no User Timing: nothing to mark */
    }
  }

  /** A wanted level whose fetch failed is no longer wanted. */
  function unmarkWanted(id) {
    NS.wanted.delete(id);
  }

  function markDrawn() {
    if (!NS.drawnPending.length) return;
    const docs = NS.drawnPending;
    NS.drawnPending = [];
    for (const doc of docs) {
      if (!NS.wanted.delete(doc.level_id)) continue;
      try {
        performance.mark('atlas:drawn:' + doc.kind + ':' + doc.level_id);
      } catch (e) {
        /* no User Timing: nothing to mark */
      }
    }
    dom.stage.setAttribute('data-atlas-drawn-level', docs[docs.length - 1].level_id);
  }

  function nestedRoot(theme) {
    if (!NS.on || !theme || theme.kind !== 'theme') return null;
    return NESTED.rootFor(NS.map, theme.id, NS.hierarchy);
  }

  /**
   * GET one level of the picked map in `hierarchy`, through that map's own
   * level URL (cached per map, hierarchy and id); a body for another map,
   * hierarchy or level is refused.
   */
  function fetchLevel(id, kind, hierarchy) {
    const map = NS.map;
    const url = NESTED.levelUrl(map, hierarchy, id);
    if (!url) return Promise.reject(new FetchError(0, 'bad_level', 'The level could not be read.'));
    const key = NESTED.levelKey(map, hierarchy, id);
    const hit = NS.docs.get(key);
    if (hit) {
      NS.docs.delete(key);
      NS.docs.set(key, hit);
      return hit.then((doc) => {
        const problem = NESTED.levelProblem(doc, { levelId: id, kind });
        if (problem) throw new FetchError(0, 'bad_level', problem);
        return doc;
      });
    }
    const p = getJSON(url).then((doc) => {
      const problem = NESTED.levelProblem(doc, { levelId: id, map, hierarchy });
      if (problem) throw new FetchError(0, 'bad_level', problem);
      if (NS.docs.get(key) === p) NS.resolved.set(key, doc);
      return doc;
    });
    p.catch(() => {
      if (NS.docs.get(key) === p) NS.docs.delete(key);
    });
    NS.docs.set(key, p);
    while (NS.docs.size > LEVEL_CACHE) {
      const old = NS.docs.keys().next().value;
      NS.docs.delete(old);
      NS.resolved.delete(old);
    }
    return p.then((doc) => {
      const problem = NESTED.levelProblem(doc, { levelId: id, kind });
      if (problem) throw new FetchError(0, 'bad_level', problem);
      return doc;
    });
  }

  /** Hang a fetched level's children under `node` (a theme, group or leaf). */
  function attachLevel(node, doc) {
    if (TIMING) NS.drawnPending.push(doc);
    node.doc = doc;
    node.levelId = doc.level_id;
    node.next = null;
    if (doc.kind === 'group') {
      const entries = new Map((doc.children || []).map((c) => [c.id, c]));
      node.children = NESTED.placeChildren(node, doc.children).map((p) => {
        const c = entries.get(p.id);
        return makeNode(p.kind, {
          id: p.id,
          levelId: p.id,
          hierarchy: doc.hierarchy,
          label: NESTED.displayName(c),
          placeholder: NESTED.isPlaceholder(c),
          value: num(c.claim_count) || 0,
          x: p.x,
          y: p.y,
          r: p.r,
          parent: node,
        });
      });
      node.bundles = NESTED.resolveBundles(doc);
    } else {
      const entries = new Map((doc.nodes || []).map((n) => [n.id, n]));
      node.children = NESTED.leafPositions(node, doc.nodes).map((p) => {
        const n = entries.get(p.id);
        return makeNode('lnode', {
          id: p.id,
          key: p.kind === 'claim' ? 'c-' + simple(p.id) : null,
          sub: p.kind,
          label: n.label || '',
          // A leaf claim carries no colour value (backlog a4fc9750).
          truth: null,
          x: p.x,
          y: p.y,
          r: p.r,
          parent: node,
        });
      });
      node.bundles = [];
    }
    node.childById = new Map(node.children.map((c) => [c.id, c]));
    for (const c of node.children) NS.minR = Math.min(NS.minR, c.r);
    node.state = 'ok';
    node.error = null;
  }

  function resetNested(node) {
    if (!node || !node.doc) return;
    node.doc = null;
    node.children = null;
    node.childById = null;
    node.bundles = null;
    node.state = 'idle';
  }

  async function loadNestedTheme(theme) {
    const id = nestedRoot(theme);
    if (!id) {
      // Not on this map: nothing to open.
      theme.children = [];
      theme.state = 'ok';
      theme.error = null;
      redrawPanel(theme);
      redraw();
      return;
    }
    theme.state = 'loading';
    redraw();
    markWanted(id);
    try {
      attachLevel(theme, await fetchLevel(id, 'group', NS.hierarchy));
    } catch (e) {
      unmarkWanted(id);
      theme.state = isAbort(e) ? 'idle' : 'error';
      theme.error = e.message;
    }
    redrawPanel(theme);
    redraw();
  }

  async function loadNestedNode(node) {
    if (node.state === 'loading') return;
    node.state = 'loading';
    redraw();
    markWanted(node.levelId);
    try {
      attachLevel(node, await fetchLevel(node.levelId, node.kind, node.hierarchy));
    } catch (e) {
      unmarkWanted(node.levelId);
      node.state = isAbort(e) ? 'idle' : 'error';
      node.error = e.message;
    }
    redrawPanel(node);
    redraw();
  }

  function themeOf(node) {
    for (let n = node; n; n = n.parent) if (n.kind === 'theme') return n;
    return null;
  }

  function setHierarchy(h) {
    if (h !== 'meaning' && h !== 'links') return;
    NS.hierarchy = h;
    for (const b of dom.switchButtons) b.setAttribute('aria-pressed', String(b.getAttribute('data-hierarchy') === h));
    for (const t of S.themesById.values()) if (t.doc && t.doc.hierarchy !== h) resetNested(t);
  }

  /**
   * Attach `doc` under its theme: fetch its breadcrumb ancestors (in
   * parallel), hang each under the one before, and return the node for `doc`.
   */
  async function attachChain(theme, doc) {
    if (doc.theme_id !== theme.id) {
      setNotice('That group belongs to another theme.');
      return null;
    }
    if (doc.hierarchy !== NS.hierarchy) setHierarchy(doc.hierarchy);
    const ids = NESTED.chainIds(doc);
    if (ids[0] !== NESTED.rootFor(NS.map, theme.id, doc.hierarchy)) {
      setNotice('That group is not under this theme on this map.');
      return null;
    }
    let docs;
    try {
      docs = await Promise.all(ids.map((id) => (id === doc.level_id ? doc : fetchLevel(id, 'group', doc.hierarchy))));
    } catch (e) {
      if (!isAbort(e)) setNotice(e.message);
      return null;
    }
    if (!theme.doc || theme.doc.level_id !== ids[0]) attachLevel(theme, docs[0]);
    let cur = theme;
    for (let i = 1; i < ids.length; i++) {
      const child = cur.childById && cur.childById.get(ids[i]);
      if (!child || child.kind !== docs[i].kind) {
        setNotice('The map changed: that group is no longer where its link said.');
        return cur;
      }
      if (!child.doc || child.doc.level_id !== ids[i]) attachLevel(child, docs[i]);
      cur = child;
    }
    return cur;
  }

  /**
   * Follow a cross-group link: fly to `target` ({level_id, theme_id}), in
   * this theme or another. A link stays in the hierarchy of the level that
   * lists it (`hierarchy`).
   */
  async function goToLevel(target, hierarchy) {
    const theme = S.themesById.get(target.theme_id);
    if (!theme) {
      setNotice('That group is in a theme that is not on this map yet.');
      return;
    }
    let doc;
    markWanted(target.level_id);
    try {
      doc = await fetchLevel(target.level_id, null, hierarchy);
    } catch (e) {
      unmarkWanted(target.level_id);
      if (!isAbort(e)) setNotice(e.message);
      return;
    }
    const node = await attachChain(theme, doc);
    if (node) select(node, true);
  }

  /** The nested level the viewer is looking at: the deepest one in view, else the selection's. */
  function nestedFocus() {
    for (const start of [S.deepest, S.selected]) {
      for (let n = start; n; n = n.parent) if (n.doc) return n;
    }
    return null;
  }

  /** Frame `node` at once, with no flight: a flip must land within the budget. */
  function frameNow(node) {
    S.flight = null;
    S.cam = { cx: node.x, cy: node.y, k: clampK(V() / (2.2 * node.r)) };
    redraw();
    settle();
  }

  /** The meaning/links switch: jump to the counterpart of the level in view. */
  async function flipSwitch(h) {
    if (!NS.on || h === NS.hierarchy) return;
    const focus = nestedFocus();
    const target = focus ? NESTED.switchTarget(focus.doc) : null;
    const theme = focus ? themeOf(focus) : null;
    if (!target || !theme || target.hierarchy !== h) {
      setHierarchy(h);
      redraw();
      return;
    }
    let doc;
    markWanted(target.level_id);
    try {
      doc = await fetchLevel(target.level_id, null, target.hierarchy);
    } catch (e) {
      unmarkWanted(target.level_id);
      if (!isAbort(e)) setNotice(e.message);
      return;
    }
    setHierarchy(h);
    const node = await attachChain(theme, doc);
    if (node) {
      frameNow(node);
      S.selected = node;
      showNodePanel(node);
    }
  }

  /**
   * Show a theme as the picked map draws it: the map's name and count (or
   * "Not on this map"). The layout route's label and count are kept, so a
   * map switch never moves a circle and a page without a map list is as
   * before.
   */
  function applyMapToTheme(t) {
    if (!NS.on || !t || t.kind !== 'theme') return;
    if (t.layoutValue === undefined) {
      t.layoutLabel = t.label;
      t.layoutValue = t.value;
    }
    const m = NESTED.themeOnMap(NS.map, t.id);
    t.label = m.label;
    t.value = m.count || 0;
    t.placeholder = m.placeholder;
    t.offMap = !m.onMap;
  }

  /** Forget what a theme opened onto, so the picked map's levels load. */
  function resetTheme(t) {
    t.doc = null;
    t.children = null;
    t.childById = null;
    t.bundles = null;
    t.next = null;
    t.state = 'idle';
    t.error = null;
  }

  function setMap(key) {
    const next = NS.maps.find((m) => m.key === key);
    if (!next || next === NS.map) return;
    NS.map = next;
    NS.minR = Infinity;
    for (const t of S.themesById.values()) {
      resetTheme(t);
      applyMapToTheme(t);
    }
    S.selected = null;
    // Links, Sources and Timeline show the map they were opened on.
    if (viewOpen && S.root) showNodePanel(S.root);
    if (PREVIEW) loadPreviewTop();
    else fitRoot(true);
    redraw();
  }

  /** The preview's top level: one synthetic region holding the picked map's themes. */
  function loadPreviewTop() {
    resetScene();
    setNotice('');
    S.mode = 'layout';
    S.run = null;
    S.scale = 1;
    const themes = (NS.map ? NS.map.themes : []).map((t) =>
      makeNode('theme', { id: t.theme_id, label: t.label, value: t.claim_count }),
    );
    const region = makeNode('region', {
      id: 'preview-region',
      label: 'Preview region (synthetic)',
      x: 0,
      y: 0,
      r: WORLD / 2,
      value: themes.reduce((s, t) => s + t.value, 0),
      themeCount: themes.length,
      state: 'ok',
      links: [],
      children: themes,
    });
    packInto(themes, 0, 0, region.r * 0.85);
    for (const t of themes) {
      t.parent = region;
      S.themesById.set(t.id, t);
    }
    S.regionsById.set(region.id, region);
    S.root = makeNode('root', { label: 'Preview', x: 0, y: 0, r: region.r * 1.1, children: [region], state: 'ok', links: [] });
    region.parent = S.root;
    fitRoot(false);
    showNodePanel(S.root);
    setPanelStatus('');
    redraw();
  }

  function initNested() {
    NS.maps = NESTED ? NESTED.parseMaps(root.getAttribute('data-atlas-maps')) : [];
    NS.on = Boolean(NESTED && NS.maps.length);
    if (!NS.on) return;
    NS.map = NS.maps[0];
    // Lay the leaf legend out now (still invisible), so showing it later
    // never resizes the canvas; without a map list it takes no row at all.
    if (dom.leafLegend) dom.leafLegend.hidden = false;
    if (dom.mapSelect && dom.mapPicker) {
      for (const m of NS.maps) {
        const o = el('option', null, m.label);
        o.value = m.key;
        dom.mapSelect.appendChild(o);
      }
      dom.mapSelect.addEventListener('change', () => setMap(dom.mapSelect.value));
      dom.mapPicker.hidden = false;
    }
    if (dom.switchBox) {
      for (const b of dom.switchButtons) b.addEventListener('click', () => flipSwitch(b.getAttribute('data-hierarchy')));
      dom.switchBox.hidden = false;
    }
  }

  // ---- nested drawing ------------------------------------------------------

  function toneColour(tone) {
    return tone === 'support' ? colours.accent : tone === 'oppose' ? colours.critical : colours.muted;
  }

  /** Agents (diamond) and evidence (square): outlines with no belief colour. */
  function drawGlyph(item) {
    const { node, sx, sy, rs } = item;
    const d = rs * 1.15;
    ctx.beginPath();
    if (node.sub === 'agent') {
      ctx.moveTo(sx, sy - d);
      ctx.lineTo(sx + d, sy);
      ctx.lineTo(sx, sy + d);
      ctx.lineTo(sx - d, sy);
      ctx.closePath();
    } else {
      ctx.rect(sx - rs, sy - rs, 2 * rs, 2 * rs);
    }
    ctx.fillStyle = colours.stage;
    ctx.fill();
    ctx.lineWidth = 1.5;
    ctx.strokeStyle = colours.outline;
    ctx.stroke();
    if (S.selected === node) {
      ctx.beginPath();
      ctx.arc(sx, sy, d + 3, 0, 2 * Math.PI);
      ctx.strokeStyle = colours.accent;
      ctx.lineWidth = 2;
      ctx.stroke();
    }
    drawLabel(node.label, sx, sy + rs + 10, rs * 1.5, smoothstep(28, 60, rs));
  }

  function arrowHead(x, y, angle, size, colour) {
    ctx.beginPath();
    ctx.moveTo(x, y);
    ctx.lineTo(x - size * Math.cos(angle - 0.4), y - size * Math.sin(angle - 0.4));
    ctx.lineTo(x - size * Math.cos(angle + 0.4), y - size * Math.sin(angle + 0.4));
    ctx.closePath();
    ctx.fillStyle = colour;
    ctx.fill();
  }

  /**
   * Which loaded levels draw their links this frame: group levels near the
   * view's size (a much larger one is not in focus, its bundles would only
   * cross the screen) and leaves that fill a quarter of it.
   */
  function planNestedLinks(items) {
    const plan = { groups: [], leaves: [], labels: [] };
    for (const it of items) {
      const node = it.node;
      if (!node.doc || node.state !== 'ok' || it.rs < LEAF_DETAIL * V()) continue;
      if (node.doc.kind === 'leaf') plan.leaves.push(it);
      else if (it.rs <= 2 * V()) plan.groups.push(it);
    }
    NS.leafShown = plan.leaves.length > 0;
    return plan;
  }

  /** Group bundles and stubs, leaf edges with their flows and outgoing stubs. */
  function drawNestedLinks(plan) {
    const now = performance.now() / 1000;
    const moving = motionOK();
    for (const it of plan.groups) drawGroupBundles(it.node, it, plan.labels);
    for (const it of plan.leaves) drawLeafFlows(it.node, it, plan.labels, now, moving);
  }

  /** The scene node of a level, if it is attached anywhere on the map. */
  function levelNode(levelId) {
    for (const t of S.themesById.values()) {
      const stack = [t];
      while (stack.length) {
        const n = stack.pop();
        if (n.levelId === levelId) return n;
        if (n.doc && n.doc.kind === 'group' && n.children) for (const c of n.children) stack.push(c);
      }
    }
    return null;
  }

  function drawGroupBundles(node, it, labels) {
    const named = it.rs >= 0.35 * V();
    const bundles = node.bundles || [];
    const max = bundles.reduce((m, b) => Math.max(m, b.count || 0), 1);
    for (const b of bundles) {
      const a = node.childById.get(b.source);
      if (!a) continue;
      const [ax, ay] = toScreen(a.x, a.y);
      const ar = a.r * S.cam.k;
      if (ar < 6) continue;
      const width = NESTED.bundleWidth(b.count, max);
      let pts;
      let fly;
      if (b.sibling) {
        const t = node.childById.get(b.target);
        if (!t) continue;
        const [bx, by] = toScreen(t.x, t.y);
        // Rim to rim, so the bundle shows between the circles it joins.
        const d = Math.hypot(bx - ax, by - ay) || 1;
        const br = t.r * S.cam.k;
        if (d <= ar + br) continue;
        const ux = (bx - ax) / d;
        const uy = (by - ay) / d;
        pts = curvePoints(ax + ux * ar, ay + uy * ar, bx - ux * br, by - uy * br);
        fly = () => select(t, true);
      } else {
        // A stub: from the child's rim out past the level's rim, toward the
        // target if it is on the map, else at an angle fixed by its id.
        const to = b.to;
        const there = levelNode(to.level_id);
        let angle = NESTED.stubAngle(b.target);
        if (there) {
          const [tx, ty] = toScreen(there.x, there.y);
          angle = Math.atan2(ty - it.sy, tx - it.sx);
        }
        const reach = it.rs * 1.02 + 24;
        const ex = it.sx + Math.cos(angle) * reach;
        const ey = it.sy + Math.sin(angle) * reach;
        const d = Math.hypot(ex - ax, ey - ay) || 1;
        pts = curvePoints(ax + ((ex - ax) / d) * ar, ay + ((ey - ay) / d) * ar, ex, ey);
        fly = () => goToLevel(to, node.doc.hierarchy);
        if (named) labels.push({ x: ex, y: ey, text: '→ ' + NESTED.displayName(to) + ' · ' + (b.count || 0), angle });
      }
      ctx.lineWidth = width;
      ctx.strokeStyle = colours.muted;
      ctx.setLineDash([]);
      ctx.globalAlpha = 0.5;
      strokePoints(pts, 0, 16);
      if (b.net_sign === -1) {
        ctx.strokeStyle = colours.critical;
        ctx.setLineDash([6, 4]);
        strokePoints(pts, 4, 12);
        ctx.setLineDash([]);
      }
      ctx.globalAlpha = 1;
      S.curves.push({ pts, fly, nested: true });
    }
  }

  /** The kinds of an edge's two leaf nodes, which edgeStyle needs to tell evidence from the rest. */
  function leafEnds(leaf, e) {
    const s = leaf.childById.get(e.source);
    const t = leaf.childById.get(e.target);
    return { source: s ? s.sub : null, target: t ? t.sub : null };
  }

  function drawLeafFlows(node, it, labels, now, moving) {
    const edges = node.doc.edges || [];
    // Thinner strokes in a dense leaf, so its flows stay legible.
    const density = Math.max(0.35, Math.min(1, Math.sqrt(60 / Math.max(1, edges.length))));
    const zoom = density * Math.max(0.5, Math.min(2.5, it.rs / (0.45 * V())));
    for (const e of edges) {
      const s = node.childById.get(e.source);
      const t = node.childById.get(e.target);
      if (!s || !t) continue;
      const style = NESTED.edgeStyle(e, leafEnds(node, e));
      const [sx, sy] = toScreen(s.x, s.y);
      const [tx, ty] = toScreen(t.x, t.y);
      const len = Math.hypot(tx - sx, ty - sy);
      if (len < 1) continue;
      const ux = (tx - sx) / len;
      const uy = (ty - sy) / len;
      // From rim to rim, so arrows and particles stay visible.
      const s0 = Math.min(len / 2, s.r * S.cam.k);
      const t0 = Math.min(len / 2, t.r * S.cam.k);
      const x0 = sx + ux * s0;
      const y0 = sy + uy * s0;
      const x1 = tx - ux * t0;
      const y1 = ty - uy * t0;
      const colour = toneColour(style.tone);
      ctx.strokeStyle = colour;
      ctx.lineWidth = style.width * zoom;
      ctx.setLineDash(style.dash);
      ctx.globalAlpha = style.alpha;
      ctx.beginPath();
      ctx.moveTo(x0, y0);
      ctx.lineTo(x1, y1);
      ctx.stroke();
      ctx.setLineDash([]);
      if (style.flows) {
        const angle = Math.atan2(y1 - y0, x1 - x0);
        const size = 4 + style.width * zoom;
        // The arrow points the way belief moves: into the target, or back
        // out of it for an opposing link.
        if (style.direction > 0) arrowHead(x1, y1, angle, size, colour);
        else arrowHead(x0, y0, angle + Math.PI, size, colour);
        if (moving) {
          ctx.globalAlpha = 0.95;
          ctx.fillStyle = colour;
          const pr = Math.max(1.5, 0.6 * style.width * zoom);
          for (const f of NESTED.particleFractions(now, style, NESTED.edgePhase(e))) {
            ctx.beginPath();
            ctx.arc(x0 + (x1 - x0) * f, y0 + (y1 - y0) * f, pr, 0, 2 * Math.PI);
            ctx.fill();
          }
          NS.animate = true;
        }
      }
      ctx.globalAlpha = 1;
    }
    for (const o of node.doc.outgoing || []) {
      const angle = NESTED.stubAngle(o.target.level_id);
      const px = it.sx + Math.cos(angle) * it.rs * 1.04;
      const py = it.sy + Math.sin(angle) * it.rs * 1.04;
      ctx.strokeStyle = o.net_sign === -1 ? colours.critical : colours.muted;
      ctx.lineWidth = 1;
      ctx.globalAlpha = 0.25;
      for (const id of o.sources || []) {
        const n = node.childById.get(id);
        if (!n) continue;
        const [nx, ny] = toScreen(n.x, n.y);
        ctx.beginPath();
        ctx.moveTo(nx, ny);
        ctx.lineTo(px, py);
        ctx.stroke();
      }
      ctx.globalAlpha = 1;
      ctx.beginPath();
      ctx.arc(px, py, 5, 0, 2 * Math.PI);
      ctx.fillStyle = colours.accent;
      ctx.fill();
      const ex = px + Math.cos(angle) * 18;
      const ey = py + Math.sin(angle) * 18;
      const to = o.target;
      labels.push({ x: ex, y: ey, text: '→ ' + NESTED.displayName(to) + ' · ' + (o.count || 0), angle });
      const pts = [];
      for (let i = 0; i <= 4; i++) pts.push([px + (ex - px) * (i / 4), py + (ey - py) * (i / 4)]);
      S.curves.push({ pts, fly: () => goToLevel(to, node.doc.hierarchy), nested: true });
    }
  }

  function drawStubLabels(labels) {
    ctx.font = '11px system-ui, sans-serif';
    ctx.textBaseline = 'middle';
    ctx.fillStyle = colours.label;
    for (const l of labels) {
      ctx.textAlign = Math.cos(l.angle) >= 0 ? 'left' : 'right';
      const dx = Math.cos(l.angle) >= 0 ? 4 : -4;
      ctx.fillText(l.text, l.x + dx, l.y);
    }
  }

  // ---- nested panels -------------------------------------------------------

  /** A nested level (or a theme holding one): its children, and its links out. */
  function showLevelPanel(node) {
    const doc = node.doc;
    const s = section(doc.kind === 'leaf' ? 'In this subgraph' : 'Groups');
    const ul = el('ul', 'atlas__list');
    for (const c of node.children || []) {
      const li = el('li');
      const words = c.kind === 'lnode' ? (c.sub === 'claim' ? '' : c.sub === 'agent' ? 'Agent: ' : 'Evidence: ') : '';
      li.appendChild(button('atlas__item' + (c.placeholder ? ' atlas__item--placeholder' : ''), words + (c.label || ''), () => select(c, true)));
      if (c.kind !== 'lnode' && c.value) li.appendChild(el('span', 'small muted', (num(c.value) || 0).toLocaleString()));
      if (c.kind === 'leaf') li.appendChild(el('span', 'small muted', ' subgraph'));
      ul.appendChild(li);
    }
    s.appendChild(ul);
    const out =
      doc.kind === 'group'
        ? (node.bundles || []).filter((b) => !b.sibling).map((b) => ({ to: b.to, count: b.count }))
        : (doc.outgoing || []).map((o) => ({ to: o.target, count: o.count }));
    if (out.length) {
      const ls = section('Links to other groups');
      const lu = el('ul', 'atlas__list');
      for (const o of out) {
        const li = el('li');
        li.appendChild(button('atlas__item', NESTED.displayName(o.to) + ' · ' + (o.count || 0), () => goToLevel(o.to, doc.hierarchy)));
        lu.appendChild(li);
      }
      ls.appendChild(lu);
    }
    const other = NESTED.switchTarget(doc);
    if (other) {
      const ss = section(null);
      ss.appendChild(
        button('button-quiet', other.hierarchy === 'links' ? 'See it grouped by links' : 'See it grouped by meaning', () => flipSwitch(other.hierarchy)),
      );
    }
    if (doc.kind === 'leaf') {
      dom.panelBody.appendChild(
        el('p', 'small muted', 'Dashed links are estimates: link strength × sign, with no belief value. Thick solid links from evidence carry its stored mass; thin solid ones with no dots have no stored mass we can read, and take their colour from supports or refutes.'),
      );
    }
  }

  /** A claim, agent or evidence node of a leaf, with the flows in and out of it. */
  function showLeafNodePanel(node) {
    clearPanel(node.sub === 'agent' ? 'Agent' : node.sub === 'evidence' ? 'Evidence' : 'Claim');
    dom.panelBody.appendChild(el('p', 'atlas__content', node.label));
    if (node.sub === 'claim') {
      truthBar(dom.panelBody, node.truth);
      if (!PREVIEW && cfg.claimPage && uuid(node.id)) dom.panelBody.appendChild(link(cfg.claimPage + node.id, 'Open the claim', 'small'));
    }
    const leaf = node.parent;
    if (node.sub === 'claim' && leaf && leaf.doc) viewButtonsFor(uuid(node.id), S.themesById.get(leaf.doc.theme_id));
    const edges = (leaf && leaf.doc && leaf.doc.edges) || [];
    for (const [title, mine, otherEnd] of [
      ['Into it', (e) => e.target === node.id, (e) => e.source],
      ['Out of it', (e) => e.source === node.id, (e) => e.target],
    ]) {
      const list = edges.filter(mine);
      if (!list.length) continue;
      const s = section(title);
      const ul = el('ul', 'atlas__list');
      for (const e of list) {
        const other = leaf.childById.get(otherEnd(e));
        if (!other) continue;
        const style = NESTED.edgeStyle(e, leafEnds(leaf, e));
        const weight = style.flows
          ? ' · ' + (num(e.flow_weight) || 0).toFixed(2) + (style.estimate ? ' (estimate)' : '')
          : style.noMass
            ? ' · no stored mass'
            : '';
        const li = el('li');
        li.appendChild(button('atlas__item', e.relationship.toLowerCase() + ': ' + other.label + weight, () => select(other, true)));
        ul.appendChild(li);
      }
      s.appendChild(ul);
    }
  }

  // ---- drawing -------------------------------------------------------------

  function smoothstep(a, b, x) {
    const t = Math.max(0, Math.min(1, (x - a) / (b - a)));
    return t * t * (3 - 2 * t);
  }

  const wrapCache = new Map();
  function wrap(text, fontPx, maxWidth) {
    const key = text + '|' + fontPx + '|' + Math.round(maxWidth);
    const hit = wrapCache.get(key);
    if (hit) return hit;
    ctx.font = fontPx + 'px system-ui, sans-serif';
    const words = text.split(' ');
    const lines = [];
    let line = '';
    for (const w of words) {
      const next = line ? line + ' ' + w : w;
      if (ctx.measureText(next).width > maxWidth && line) {
        lines.push(line);
        line = w;
        if (lines.length === 3) break;
      } else {
        line = next;
      }
    }
    if (lines.length < 3 && line) lines.push(line);
    if (wrapCache.size > 4000) wrapCache.clear();
    wrapCache.set(key, lines);
    return lines;
  }

  function drawLabel(text, sx, sy, rs, alpha, colour) {
    if (!text || alpha <= 0.02) return;
    const fontPx = Math.round(Math.max(11, Math.min(18, rs / 5)));
    const lines = wrap(text, fontPx, Math.max(40, rs * 1.6));
    ctx.globalAlpha = alpha;
    ctx.fillStyle = colour || colours.label;
    ctx.font = fontPx + 'px system-ui, sans-serif';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    const top = sy - ((lines.length - 1) * fontPx * 1.2) / 2;
    lines.forEach((l, i) => ctx.fillText(l, sx, top + i * fontPx * 1.2));
    ctx.globalAlpha = 1;
  }

  function visible(sx, sy, rs) {
    return sx + rs >= 0 && sy + rs >= 0 && sx - rs <= S.width && sy - rs <= S.height;
  }

  function collect(node, out) {
    const [sx, sy] = toScreen(node.x, node.y);
    const rs = node.r * S.cam.k;
    if (node.kind !== 'root') {
      if (!visible(sx, sy, rs)) return;
      if ((node.kind === 'claim' || node.kind === 'ring' || node.kind === 'lnode') && rs < MIN_CLAIM_PX) return;
      out.push({ node, sx, sy, rs });
      maybeLoad(node, rs);
    }
    if (node.children) for (const c of node.children) collect(c, out);
  }

  function curvePoints(ax, ay, bx, by) {
    const mx = (ax + bx) / 2;
    const my = (ay + by) / 2;
    const dx = bx - ax;
    const dy = by - ay;
    const cx = mx - dy * 0.15;
    const cy = my + dx * 0.15;
    const pts = [];
    for (let i = 0; i <= 16; i++) {
      const t = i / 16;
      const u = 1 - t;
      pts.push([u * u * ax + 2 * u * t * cx + t * t * bx, u * u * ay + 2 * u * t * cy + t * t * by]);
    }
    return pts;
  }

  function strokePoints(pts, from, to) {
    ctx.beginPath();
    for (let i = from; i <= to; i++) {
      if (i === from) ctx.moveTo(pts[i][0], pts[i][1]);
      else ctx.lineTo(pts[i][0], pts[i][1]);
    }
    ctx.stroke();
  }

  function drawBundles() {
    S.curves = [];
    const scopes = [];
    if (S.root && S.mode === 'layout') scopes.push(S.root);
    for (const r of S.regionsById.values()) if (r.state === 'ok') scopes.push(r);
    for (const scope of scopes) {
      const lks = scope.links || [];
      const maxTotal = lks.reduce((m, l) => Math.max(m, l.total || 0), 1);
      for (const l of lks) {
        const a = scope === S.root ? S.regionsById.get(l.a) : S.themesById.get(l.a);
        if (!a) continue;
        let b;
        let stub = false;
        if (l.kind === 'theme_region') {
          b = S.regionsById.get(l.b);
          stub = true;
        } else if (scope === S.root) {
          b = S.regionsById.get(l.b);
        } else {
          b = S.themesById.get(l.b);
        }
        if (!b) continue;
        const [ax, ay] = toScreen(a.x, a.y);
        let [bx, by] = toScreen(b.x, b.y);
        if (scope !== S.root && a.r * S.cam.k < 6) continue;
        if (stub) {
          const len = Math.hypot(bx - ax, by - ay) || 1;
          const reach = a.r * S.cam.k + 40;
          bx = ax + ((bx - ax) / len) * reach;
          by = ay + ((by - ay) / len) * reach;
        }
        const pts = curvePoints(ax, ay, bx, by);
        const width = 1 + 7 * Math.sqrt((l.total || 0) / maxTotal);
        ctx.lineWidth = width;
        ctx.strokeStyle = colours.muted;
        ctx.setLineDash([]);
        ctx.globalAlpha = 0.55;
        strokePoints(pts, 0, 16);
        const share = Math.max(0, Math.min(1, num(l.refute_share) || 0));
        if (share > 0) {
          const half = Math.max(1, Math.round(share * 8));
          ctx.strokeStyle = colours.critical;
          ctx.setLineDash([6, 4]);
          strokePoints(pts, Math.max(0, 8 - half), Math.min(16, 8 + half));
          ctx.setLineDash([]);
        }
        ctx.globalAlpha = 1;
        if (stub) {
          const region = S.regionsById.get(l.b);
          ctx.fillStyle = colours.label;
          ctx.font = '11px system-ui, sans-serif';
          ctx.textAlign = 'left';
          ctx.fillText((region ? region.label : '') + ' · ' + (l.total || 0), bx + 4, by);
        }
        S.curves.push({ link: l, pts, a, b: stub ? S.regionsById.get(l.b) : b, stub });
      }
    }
  }

  function drawNode(item) {
    const { node, sx, sy, rs } = item;
    if (node.kind === 'lnode' && node.sub !== 'claim') {
      drawGlyph(item);
      return;
    }
    ctx.beginPath();
    ctx.arc(sx, sy, rs, 0, 2 * Math.PI);
    if (node.kind === 'region' || node.kind === 'unplaced') {
      ctx.fillStyle = colours.region;
      ctx.fill();
      ctx.lineWidth = 1;
      ctx.strokeStyle = colours.outline;
      ctx.globalAlpha = 0.35;
      ctx.setLineDash(node.kind === 'unplaced' ? [4, 4] : []);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.globalAlpha = 1;
    } else if (node.kind === 'group' || node.kind === 'leaf') {
      // A nested group or leaf: no belief colour (it has no value of its own).
      ctx.fillStyle = node.kind === 'leaf' ? colours.stage : colours.region;
      ctx.fill();
      ctx.lineWidth = node.kind === 'leaf' ? 2 : 1;
      ctx.strokeStyle = colours.outline;
      ctx.globalAlpha = 0.6;
      ctx.stroke();
      ctx.globalAlpha = 1;
    } else if (node.kind === 'theme') {
      ctx.fillStyle = colours.theme;
      ctx.fill();
      ctx.lineWidth = 1;
      ctx.strokeStyle = colours.outline;
      ctx.globalAlpha = 0.5;
      ctx.stroke();
      ctx.globalAlpha = 1;
    } else {
      ctx.fillStyle = fillFor(node.truth);
      ctx.fill();
      ctx.lineWidth = 1;
      ctx.strokeStyle = colours.outline;
      ctx.stroke();
      if (node.contested) {
        ctx.beginPath();
        ctx.arc(sx, sy, rs + 3, 0, 2 * Math.PI);
        ctx.strokeStyle = colours.critical;
        ctx.setLineDash([4, 3]);
        ctx.lineWidth = 2;
        ctx.stroke();
        ctx.setLineDash([]);
      }
    }
    if (S.selected === node) {
      ctx.beginPath();
      ctx.arc(sx, sy, rs + 2, 0, 2 * Math.PI);
      ctx.strokeStyle = colours.accent;
      ctx.lineWidth = 2;
      ctx.stroke();
    }
    const parentFade = node.children && node.children.length ? 1 - smoothstep(0.3 * V(), 0.45 * V(), rs) : 1;
    drawLabel(node.label, sx, sy, rs, smoothstep(28, 60, rs) * parentFade, node.placeholder ? colours.muted : null);
    if (node.state === 'error' && rs > 20) {
      ctx.fillStyle = colours.critical;
      ctx.font = '12px system-ui, sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText('Couldn’t load, retry', sx, sy + Math.min(rs * 0.6, 40));
    }
    if (node.kind === 'theme' && node.children && !node.doc && rs > 0.35 * V()) {
      S.caption = 'Closer to the centre = closer to the theme’s core.';
    }
  }

  function drawRing() {
    const ring = S.ring;
    if (!ring || !ring.centre) return [];
    const out = [];
    const [cx, cy] = toScreen(ring.centre.x, ring.centre.y);
    for (const n of ring.inner.concat(ring.outer)) {
      const [sx, sy] = toScreen(n.x, n.y);
      const rs = n.r * S.cam.k;
      if (rs < MIN_CLAIM_PX || !visible(sx, sy, rs)) continue;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.lineTo(sx, sy);
      ctx.lineWidth = 1.5;
      if (n.family === 'refute') {
        ctx.strokeStyle = colours.critical;
        ctx.setLineDash([6, 4]);
      } else if (n.family === 'support') {
        ctx.strokeStyle = colours.accent;
        ctx.setLineDash([]);
      } else {
        ctx.strokeStyle = colours.muted;
        ctx.setLineDash([]);
      }
      ctx.stroke();
      ctx.setLineDash([]);
      out.push({ node: n, sx, sy, rs });
    }
    for (const it of out) {
      drawNode(it);
      if (it.node.crossTheme && it.node.themeLabel && it.rs > 6) {
        ctx.fillStyle = colours.muted;
        ctx.font = '11px system-ui, sans-serif';
        ctx.textAlign = 'center';
        ctx.fillText(it.node.themeLabel, it.sx, it.sy + it.rs + 12);
      }
    }
    return out;
  }

  function drawRim() {
    for (const m of S.rim) {
      const c = m.claim;
      const target = S.themesById.get(m.partner) || S.regionsById.get(m.partner);
      if (!target) continue;
      const [sx, sy] = toScreen(c.x, c.y);
      const rs = c.r * S.cam.k;
      if (rs < 4 || !visible(sx, sy, rs)) continue;
      const a = Math.atan2(target.y - c.y, target.x - c.x);
      const tipX = sx + Math.cos(a) * (rs + 6);
      const tipY = sy + Math.sin(a) * (rs + 6);
      ctx.beginPath();
      ctx.moveTo(tipX, tipY);
      ctx.lineTo(sx + Math.cos(a + 0.35) * rs, sy + Math.sin(a + 0.35) * rs);
      ctx.lineTo(sx + Math.cos(a - 0.35) * rs, sy + Math.sin(a - 0.35) * rs);
      ctx.closePath();
      ctx.fillStyle = colours.accent;
      ctx.fill();
    }
  }

  function frame() {
    S.dirty = false;
    if (S.flight) stepFlight();
    const dpr = window.devicePixelRatio || 1;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.fillStyle = colours.stage;
    ctx.fillRect(0, 0, S.width, S.height);
    S.caption = '';
    if (!S.root) return;
    drawBundles();
    const items = [];
    collect(S.root, items);
    NS.animate = false;
    const plan = planNestedLinks(items);
    // At most MAX_DRAWN items, the smallest dropped first; parents first.
    let drawn = items;
    if (items.length > MAX_DRAWN) {
      drawn = items
        .slice()
        .sort((x, y) => y.rs - x.rs)
        .slice(0, MAX_DRAWN);
      const keep = new Set(drawn);
      drawn = items.filter((i) => keep.has(i));
    }
    // Circles first, then nested bundles and leaf edges over them, then the
    // leaf nodes on top of their edges, then stub labels.
    for (const it of drawn) if (it.node.kind !== 'lnode') drawNode(it);
    drawNestedLinks(plan);
    for (const it of drawn) if (it.node.kind === 'lnode') drawNode(it);
    drawStubLabels(plan.labels);
    drawRim();
    const ringItems = drawRing();
    S.drawn = drawn.concat(ringItems);
    markDrawn();
    if (S.rim.length) {
      S.caption = (S.caption ? S.caption + ' ' : '') + 'Rim marks show links to the strongest partners only.';
    }
    if (!dom.caption || dom.caption.textContent !== S.caption) setCaption(S.caption);
    if (dom.leafLegend && dom.leafLegend.classList.contains('atlas__legend--off') === NS.leafShown) {
      dom.leafLegend.classList.toggle('atlas__legend--off', !NS.leafShown);
      // In the leaf view, dashed means an estimate; the theme-level
      // "dashed: contradicts or refutes" key would say otherwise.
      if (dom.themeDashKey) dom.themeDashKey.classList.toggle('atlas__key--off', NS.leafShown);
    }
    if (S.flight || NS.animate) redraw();
  }

  function resize() {
    const dpr = window.devicePixelRatio || 1;
    const w = Math.max(1, dom.stage.clientWidth);
    const h = Math.max(1, dom.stage.clientHeight);
    S.width = w;
    S.height = h;
    dom.canvas.setAttribute('width', String(Math.round(w * dpr)));
    dom.canvas.setAttribute('height', String(Math.round(h * dpr)));
    wrapCache.clear();
    redraw();
  }

  // ---- camera --------------------------------------------------------------

  function fitRoot(animate) {
    if (!S.root) return;
    if (animate) flyTo(S.root);
    else {
      S.cam = { cx: S.root.x, cy: S.root.y, k: V() / (2.2 * S.root.r) };
      redraw();
    }
  }

  function flyTo(node, done) {
    const w0 = V() / S.cam.k;
    const w1 = 2.2 * node.r;
    if (!motionOK()) {
      S.cam = { cx: node.x, cy: node.y, k: clampK(V() / w1) };
      S.flight = null;
      redraw();
      settle();
      if (done) done();
      return;
    }
    const i = interpolateZoom([S.cam.cx, S.cam.cy, w0], [node.x, node.y, w1]);
    S.flight = { i, start: performance.now(), duration: Math.max(250, (i.duration || 900) * 0.8), done };
    redraw();
  }

  function stepFlight() {
    const f = S.flight;
    const t = Math.min(1, (performance.now() - f.start) / f.duration);
    const [cx, cy, w] = f.i(ease(t));
    S.cam = { cx, cy, k: clampK(V() / w) };
    if (t >= 1) {
      S.flight = null;
      settle();
      if (f.done) f.done();
    }
  }

  function settle() {
    clearTimeout(S.settleTimer);
    S.settleTimer = setTimeout(updateCrumbs, SETTLE_MS);
  }

  function zoomAt(sx, sy, factor) {
    const [wx, wy] = toWorld(sx, sy);
    const k = clampK(S.cam.k * factor);
    S.cam = { cx: wx - (sx - S.width / 2) / k, cy: wy - (sy - S.height / 2) / k, k };
    S.flight = null;
    redraw();
    settle();
  }

  // ---- input ---------------------------------------------------------------

  const pointers = new Map();
  let dragMoved = false;
  let pinchDist = null;

  dom.canvas.addEventListener('pointerdown', (e) => {
    dom.canvas.setPointerCapture(e.pointerId);
    pointers.set(e.pointerId, { x: e.offsetX, y: e.offsetY });
    dragMoved = false;
    pinchDist = null;
    dom.canvas.classList.add('is-dragging');
  });

  dom.canvas.addEventListener('pointermove', (e) => {
    const prev = pointers.get(e.pointerId);
    if (!prev) return;
    const cur = { x: e.offsetX, y: e.offsetY };
    pointers.set(e.pointerId, cur);
    if (pointers.size === 2) {
      const [p1, p2] = Array.from(pointers.values());
      const d = Math.hypot(p1.x - p2.x, p1.y - p2.y);
      if (pinchDist) zoomAt((p1.x + p2.x) / 2, (p1.y + p2.y) / 2, d / pinchDist);
      pinchDist = d;
      dragMoved = true;
      return;
    }
    const dx = cur.x - prev.x;
    const dy = cur.y - prev.y;
    if (Math.abs(dx) + Math.abs(dy) > 0) {
      if (Math.abs(dx) + Math.abs(dy) > 2) dragMoved = true;
      S.cam = { cx: S.cam.cx - dx / S.cam.k, cy: S.cam.cy - dy / S.cam.k, k: S.cam.k };
      S.flight = null;
      redraw();
      settle();
    }
  });

  function endPointer(e) {
    const p = pointers.get(e.pointerId);
    pointers.delete(e.pointerId);
    if (pointers.size < 2) pinchDist = null;
    if (pointers.size === 0) dom.canvas.classList.remove('is-dragging');
    if (p && !dragMoved && e.type === 'pointerup') click(p.x, p.y);
  }
  dom.canvas.addEventListener('pointerup', endPointer);
  dom.canvas.addEventListener('pointercancel', endPointer);

  dom.canvas.addEventListener(
    'wheel',
    (e) => {
      e.preventDefault();
      zoomAt(e.offsetX, e.offsetY, Math.exp(-e.deltaY * 0.0015));
    },
    { passive: false },
  );

  /** Bundles first (within 6 px of a sampled point), then the smallest circle. */
  function hitTest(x, y) {
    for (const c of S.curves) {
      if (c.pts.some((p) => Math.hypot(p[0] - x, p[1] - y) < 6)) return { curve: c };
    }
    let best = null;
    for (const it of S.drawn) {
      if (Math.hypot(it.sx - x, it.sy - y) <= it.rs && (!best || it.rs < best.rs)) best = it;
    }
    return best ? { node: best.node } : null;
  }

  function click(x, y) {
    const hit = hitTest(x, y);
    if (!hit) return;
    if (hit.curve) {
      if (hit.curve.fly) {
        hit.curve.fly();
        return;
      }
      if (hit.curve.stub && hit.curve.b) {
        select(hit.curve.b, true);
        return;
      }
      showLinksPanel(hit.curve.a, hit.curve.b);
      return;
    }
    const n = hit.node;
    if (n.state === 'error') n.state = 'idle';
    if (n.kind === 'ring') {
      followClaim(n.id);
      return;
    }
    select(n, true);
  }

  // ---- selection, breadcrumb, deep link ------------------------------------

  function pathTo(node) {
    const out = [];
    for (let n = node; n; n = n.parent) out.unshift(n);
    return out;
  }

  function updateCrumbs() {
    if (!dom.crumbs || !S.root) return;
    let deepest = S.root;
    const cx = S.width / 2;
    const cy = S.height / 2;
    for (const it of S.drawn) {
      if (it.node.kind === 'ring') continue;
      if (Math.hypot(it.sx - cx, it.sy - cy) <= it.rs && it.rs >= 0.35 * V()) {
        if (pathTo(it.node).length > pathTo(deepest).length) deepest = it.node;
      }
    }
    S.deepest = deepest;
    while (dom.crumbs.firstChild) dom.crumbs.removeChild(dom.crumbs.firstChild);
    const path = pathTo(deepest);
    path.forEach((n, i) => {
      const li = el('li');
      const b = button('atlas__crumb', n.label || (n.kind === 'root' ? 'All' : n.kind), () => select(n, true));
      if (i === path.length - 1) b.setAttribute('aria-current', 'location');
      li.appendChild(b);
      dom.crumbs.appendChild(li);
    });
    if (dom.inTheme) {
      const theme = path.find((n) => n.kind === 'theme');
      S.currentTheme = theme || (S.selected && S.selected.kind === 'claim' ? S.selected.parent : null);
      dom.inTheme.disabled = !S.currentTheme;
      if (!S.currentTheme) dom.inTheme.checked = false;
    }
  }

  function writeHash(node) {
    const base = location.pathname + location.search;
    if (node && (node.kind === 'claim' || (node.kind === 'lnode' && node.sub === 'claim')) && uuid(node.id)) {
      history.replaceState(null, '', base + '#c-' + simple(node.id));
    } else if (location.hash) {
      history.replaceState(null, '', base);
    }
  }

  /** Name a claim in the Timeline or Sources view in the address bar. */
  function writeViewHash(view, claimId) {
    const hash = VIEWS.viewHash(view, claimId);
    if (hash) history.replaceState(null, '', location.pathname + location.search + hash);
  }

  function select(node, fly) {
    S.selected = node;
    writeHash(node);
    if (node.kind === 'claim') {
      showClaimPanel(node);
      if (!node.data) loadClaim(node);
      else buildRing(node, node.data);
    } else if (node.kind === 'lnode') {
      S.ring = null;
      showLeafNodePanel(node);
    } else {
      S.ring = null;
      showNodePanel(node);
    }
    if (fly) flyTo(node);
    redraw();
    settle();
  }

  function clearSelection() {
    const parent = S.selected && S.selected.parent;
    S.selected = null;
    S.ring = null;
    writeHash(null);
    if (parent) select(parent, true);
    else fitRoot(true);
  }

  function setPanelStatus(text) {
    if (dom.panelStatus) dom.panelStatus.textContent = text || '';
  }

  /** True while Links, Sources or Timeline holds the panel, not a node. */
  let viewOpen = false;

  /** Empty the panel for a new view; the view it held stops loading. */
  function clearPanel(title) {
    if (aborts.panel) aborts.panel.abort();
    viewOpen = false;
    if (dom.panelTitle) dom.panelTitle.textContent = title;
    while (dom.panelBody.firstChild) dom.panelBody.removeChild(dom.panelBody.firstChild);
    setPanelStatus('');
  }

  function section(title) {
    const s = el('section', 'atlas__section');
    if (title) s.appendChild(el('h3', null, title));
    dom.panelBody.appendChild(s);
    return s;
  }

  function unavailable(container, reason, retry) {
    const p = el('p', 'section-unavailable small', reason || 'Not available right now.');
    if (retry) p.appendChild(button('button-quiet atlas__retry', 'Retry', retry));
    container.appendChild(p);
  }

  /** Show what a load brought to `node`, unless the panel has moved on. */
  function redrawPanel(node) {
    if (S.selected !== node || viewOpen) return;
    if (node.kind === 'claim') showClaimPanel(node);
    else showNodePanel(node);
  }

  function showPanelError(message, retry) {
    clearPanel('The Atlas');
    unavailable(section(null), message, retry);
  }

  /** A node's claim count; a map's stored counts are not "you can read" (countLabel). */
  function countText(node) {
    const stored = node.kind === 'group' || node.kind === 'leaf' || (node.kind === 'theme' && NS.on);
    if (NESTED) return NESTED.countLabel(node.value, stored);
    const v = num(node.value) || 0;
    return v.toLocaleString() + (v === 1 ? ' claim you can read' : ' claims you can read');
  }

  function showNodePanel(node) {
    if (!node) return;
    const title =
      node.kind === 'root' ? (S.mode === 'packed' ? 'All themes' : 'All regions') : node.label || 'Untitled';
    clearPanel(title);
    if (node.offMap) {
      dom.panelBody.appendChild(el('p', 'small muted', 'This theme is not on the map you picked.'));
      return;
    }
    if (node.kind !== 'root' && node.kind !== 'unplaced') dom.panelBody.appendChild(el('p', 'small muted', countText(node)));
    if (node.kind === 'theme') themeViewButtons(node);
    if (node.state === 'error') unavailable(section(null), node.error, () => retryNode(node));
    const kids = node.children || [];
    if (node.kind !== 'root' && node.children === null && node.state !== 'error') {
      const s = section(null);
      const words =
        node.kind === 'group' || node.kind === 'leaf' || (node.kind === 'theme' && nestedRoot(node))
          ? 'Show what is inside'
          : node.kind === 'theme'
            ? 'Show its claims'
            : 'Show its themes';
      s.appendChild(button('button-quiet', words, () => select(node, true)));
    }
    if (node.doc) {
      showLevelPanel(node);
      return;
    }
    if (kids.length) {
      const s = section(
        node.kind === 'theme' ? 'Claims, closest to the theme’s core first' : node.kind === 'root' && S.mode === 'layout' ? 'Regions' : 'Themes',
      );
      const ul = el('ul', 'atlas__list');
      for (const c of kids) {
        const li = el('li');
        li.appendChild(button('atlas__item', c.label || 'Untitled', () => select(c, true)));
        if (c.kind !== 'claim' && c.value) li.appendChild(el('span', 'small muted', (num(c.value) || 0).toLocaleString()));
        if (c.kind === 'claim' && c.href) li.appendChild(link(c.href, 'Open', 'small'));
        ul.appendChild(li);
      }
      s.appendChild(ul);
    }
    if (node.next && node.kind === 'theme') {
      dom.panelBody.appendChild(button('button-quiet', 'Show more claims', () => loadTheme(node, true)));
    } else if (node.next && (node.kind === 'region' || node.kind === 'unplaced')) {
      dom.panelBody.appendChild(button('button-quiet', 'Show more themes', () => loadRegion(node, true)));
    } else if (node.next && node.kind === 'root' && S.mode === 'packed') {
      dom.panelBody.appendChild(button('button-quiet', 'Show more themes', morePacked));
    }
    const partners = partnerLinks(node);
    if (partners.length) {
      const s = section(node.kind === 'theme' ? 'Links to other themes' : 'Links to other regions');
      const ul = el('ul', 'atlas__list');
      for (const p of partners) {
        const li = el('li');
        li.appendChild(button('atlas__item', p.other.label + ' · ' + (p.link.total || 0), () => showLinksPanel(node, p.other)));
        ul.appendChild(li);
      }
      s.appendChild(ul);
    }
  }

  function partnerLinks(node) {
    let scope = null;
    let lookup = null;
    if (node.kind === 'region') {
      scope = S.root;
      lookup = (id) => S.regionsById.get(id);
    } else if (node.kind === 'theme' && node.parent && node.parent.kind === 'region') {
      scope = node.parent;
      lookup = (id) => S.themesById.get(id) || S.regionsById.get(id);
    }
    if (!scope || !scope.links) return [];
    const out = [];
    for (const l of scope.links) {
      const otherId = l.a === node.id ? l.b : l.b === node.id && l.kind !== 'theme_region' ? l.a : null;
      const other = otherId && lookup(otherId);
      if (other) out.push({ link: l, other });
    }
    return out.sort((x, y) => (y.link.total || 0) - (x.link.total || 0)).slice(0, 12);
  }

  function retryNode(node) {
    node.state = 'idle';
    node.error = null;
    if (node.kind === 'claim') loadClaim(node);
    else if (node.kind === 'theme') loadTheme(node, false);
    else if (node.kind === 'group' || node.kind === 'leaf') loadNestedNode(node);
    else loadRegion(node, false);
  }

  function nodeList(container, items, emptyText) {
    if (!items || !items.length) {
      if (emptyText) container.appendChild(el('p', 'small muted', emptyText));
      return;
    }
    const ul = el('ul', 'atlas__list');
    for (const n of items) ul.appendChild(nodeItem(n));
    container.appendChild(ul);
  }

  function nodeItem(n, words) {
    const li = el('li');
    const id = uuid(n.id);
    const b = button('atlas__item', (words ? words + ' ' : '') + (n.label || ''), () => id && followClaim(id));
    if (n.cross_theme && n.theme && n.theme.label) b.appendChild(el('span', 'atlas__item-theme', 'in ' + n.theme.label));
    li.appendChild(b);
    if (n.href) li.appendChild(link(n.href, 'Open', 'small'));
    return li;
  }

  function truthBar(container, truth) {
    const t = num(truth);
    if (t === null) {
      container.appendChild(el('p', 'small muted', 'No authored truth value.'));
      return;
    }
    const bar = el('div', 'atlas__truth');
    bar.setAttribute('role', 'img');
    bar.setAttribute('aria-label', 'Authored truth value ' + t.toFixed(2));
    bar.appendChild(el('span', 'atlas__truth-marker atlas__truth-marker--' + Math.round(Math.max(0, Math.min(1, t)) * 10)));
    container.appendChild(bar);
    container.appendChild(el('p', 'small muted', 'Authored truth value ' + t.toFixed(2)));
  }

  function moreButton(container, claimId, list, cursor, render) {
    if (!cursor) return;
    const b = button('button-quiet', 'Show more', async () => {
      b.disabled = true;
      try {
        const body = await getJSON(withQuery(cfg.claim + encodeURIComponent(claimId), { list, after: cursor }));
        render(body);
        b.remove();
        moreButton(container, claimId, list, body.next, render);
      } catch (e) {
        b.disabled = false;
        if (!isAbort(e)) setPanelStatus(e.message);
      }
    });
    container.appendChild(b);
  }

  function showClaimPanel(node) {
    clearPanel('Claim');
    const body = node.data;
    if (node.state === 'loading' && !body) {
      setPanelStatus('Loading the claim…');
      dom.panelBody.appendChild(el('p', 'atlas__content', node.label));
      return;
    }
    if (node.state === 'error' && !body) {
      dom.panelBody.appendChild(el('p', 'atlas__content', node.label));
      unavailable(section(null), node.error, () => retryNode(node));
      return;
    }
    if (!body || !body.claim) return;
    const c = body.claim;
    const top = section(null);
    top.appendChild(el('p', 'atlas__content', c.content));
    if (c.content_truncated && c.href) top.appendChild(link(c.href, 'Read the full claim'));
    truthBar(top, c.truth_value);
    if (body.contested && body.contested.status === 'ok') {
      const k = body.contested.data;
      if (k.contested) {
        top.appendChild(
          el('p', 'atlas__contested small', 'Contested: ' + k.incoming + (k.incoming === 1 ? ' claim contradicts or refutes this' : ' claims contradict or refute this')),
        );
      }
    } else if (body.contested) {
      top.appendChild(el('p', 'small muted', body.contested.reason));
    }
    if (c.theme && c.theme.label) top.appendChild(el('p', 'small muted', 'Theme: ' + c.theme.label));

    claimViewButtons(node, body);

    if (body.provenance) provenanceSection(body.provenance);

    const ringS = section('Linked claims');
    if (!body.ring || body.ring.status !== 'ok') {
      unavailable(ringS, body.ring ? body.ring.reason : null, () => {
        node.data = null;
        retryNode(node);
      });
    } else {
      const ring = body.ring.data;
      if (ring.paper) {
        const p = el('p', 'small');
        const text = ring.paper.title || ring.paper.doi || 'Source paper';
        const href = doiHref(ring.paper.doi_href);
        if (href) {
          const a = el('a', null, text);
          a.setAttribute('href', href);
          a.setAttribute('rel', 'noopener noreferrer');
          a.setAttribute('target', '_blank');
          p.appendChild(a);
        } else {
          p.textContent = text;
        }
        ringS.appendChild(p);
      }
      if (ring.section) {
        const s = el('div');
        s.appendChild(el('h4', 'small', 'Section'));
        nodeList(s, [ring.section]);
        ringS.appendChild(s);
      }
      const edges = ring.edges || { items: [] };
      const groups = new Map();
      for (const e of edges.items || []) {
        if (!groups.has(e.words)) groups.set(e.words, []);
        groups.get(e.words).push(e);
      }
      const edgeBox = el('div');
      for (const [words, list] of groups) {
        edgeBox.appendChild(el('h4', 'small', words));
        const ul = el('ul', 'atlas__list');
        for (const e of list) ul.appendChild(nodeItem(e.neighbor));
        edgeBox.appendChild(ul);
      }
      if (!groups.size) edgeBox.appendChild(el('p', 'small muted', 'No linked claims you can read.'));
      ringS.appendChild(edgeBox);
      moreButton(ringS, c.id, 'edges', edges.next, (page) => {
        const ul = el('ul', 'atlas__list');
        for (const e of page.items || []) ul.appendChild(nodeItem(e.neighbor, e.words));
        edgeBox.appendChild(ul);
      });
      for (const [name, title] of [
        ['parents', 'Part of'],
        ['parts', 'Parts'],
        ['siblings', 'Alongside'],
      ]) {
        const l = ring[name];
        if (!l || !l.items || !l.items.length) continue;
        const box = el('div');
        box.appendChild(el('h4', 'small', title + ' (' + (num(l.total) || l.items.length) + ')'));
        nodeList(box, l.items);
        ringS.appendChild(box);
        moreButton(box, c.id, name, l.next, (page) => nodeList(box, page.items));
      }
    }

    const more = section(null);
    if (c.history_href) more.appendChild(link(c.history_href, 'History'));
    more.appendChild(document.createTextNode(' · '));
    if (c.href) more.appendChild(link(c.href, 'Claim page'));
    const share = el('div', 'atlas__embed');
    const input = el('input');
    input.setAttribute('readonly', '');
    input.setAttribute('aria-label', 'Atlas link to this claim');
    input.value = typeof c.embed_url === 'string' ? c.embed_url : '';
    const copy = button('button-quiet', 'Copy', () => {
      if (navigator.clipboard && input.value) {
        navigator.clipboard.writeText(input.value).then(
          () => setPanelStatus('Link copied.'),
          () => input.select(),
        );
      } else {
        input.select();
      }
    });
    share.appendChild(input);
    share.appendChild(copy);
    more.appendChild(share);
  }

  /**
   * Who filed the claim (P3b), as rows from AtlasViews.provenanceRows. Text
   * goes in through textContent only; a document links out only through
   * doiHref, a person only through link() (same-origin paths).
   */
  function provenanceSection(prov) {
    const box = section('Provenance');
    if (prov.status !== 'ok') {
      unavailable(box, prov.reason, null);
      return;
    }
    const rows = VIEWS ? VIEWS.provenanceRows(prov.data) : null;
    if (!rows) {
      unavailable(box, 'Who filed this claim cannot be shown here.', null);
      return;
    }
    for (const row of rows) {
      box.appendChild(el('h4', 'small', row.title));
      const p = el('p', 'small');
      for (const part of row.parts) {
        if (part.href && part.external) {
          const href = doiHref(part.href);
          if (href) {
            const a = el('a', null, part.text);
            a.setAttribute('href', href);
            a.setAttribute('rel', 'noopener noreferrer');
            a.setAttribute('target', '_blank');
            p.appendChild(a);
            continue;
          }
        } else if (part.href) {
          p.appendChild(link(part.href, part.text));
          continue;
        }
        p.appendChild(document.createTextNode(part.text));
      }
      box.appendChild(p);
    }
  }

  async function showLinksPanel(a, b) {
    if (!a || !b || !uuid(a.id) || !uuid(b.id)) return;
    clearPanel('Links between ' + a.label + ' and ' + b.label);
    viewOpen = true;
    setPanelStatus('Loading links…');
    const signal = signalFor('panel');
    const box = section(null);
    const load = async (after) => {
      try {
        const body = await getJSON(
          withQuery(cfg.links, {
            from: a.id,
            to: b.id,
            run: S.run,
            structure: S.structure ? '1' : null,
            after,
          }),
          signal,
        );
        setPanelStatus('');
        if (body.status === 'layout_invalidated') {
          setNotice('The map has changed since it loaded; reloading.');
          loadTop(null);
          return;
        }
        if (num(body.total) !== null && !after) box.appendChild(el('p', 'small muted', body.total + ' links you can read'));
        for (const g of body.groups || []) {
          box.appendChild(el('h4', 'small', g.words + (num(g.count) !== null ? ' (' + g.count + ')' : '')));
          const ul = el('ul', 'atlas__list');
          for (const it of g.items || []) {
            const li = el('li');
            li.appendChild(button('atlas__item', it.source.label + ' → ' + it.target.label, () => followClaim(it.source.id)));
            ul.appendChild(li);
          }
          box.appendChild(ul);
        }
        if (body.next) {
          const more = button('button-quiet', 'Show more', () => {
            more.remove();
            load(body.next);
          });
          box.appendChild(more);
        }
      } catch (e) {
        if (isAbort(e)) return;
        setPanelStatus('');
        unavailable(box, e.message, () => showLinksPanel(a, b));
      }
    };
    load(null);
  }

  // ---- sources and timeline (P3b, P3c) --------------------------------------

  /**
   * The key of the picked map, or null on a page without a map list. A view
   * takes it once, when it opens, so its later pages stay on that map.
   */
  function pickedMap() {
    return NS.on ? NS.map.key : null;
  }

  /**
   * A theme's Sources and Timeline buttons, when the page has the routes. A
   * theme that is off the picked map has no such buttons (showNodePanel).
   */
  function themeViewButtons(theme) {
    if (!VIEWS || !uuid(theme.id) || (!cfg.sources && !cfg.timeline)) return;
    const s = section(null);
    s.className = 'atlas__section atlas__views';
    if (cfg.sources) s.appendChild(button('button-quiet', 'Sources', () => showSourcesPanel(theme)));
    if (cfg.timeline) s.appendChild(button('button-quiet', 'Timeline', () => showTimelinePanel(theme)));
  }

  /** The same claim in the other two views, where its theme offers them. */
  function claimViewButtons(node, body) {
    const id = uuid(node.id);
    const themeId = body.claim.theme ? uuid(body.claim.theme.id) : null;
    const theme = themeId ? S.themesById.get(themeId) : null;
    // On a map its own leaf, not the viewer's layout, says which theme holds a claim.
    if (NS.on || body.claim.is_current === false) return;
    viewButtonsFor(id, theme);
  }

  /** The buttons that open a claim in its theme's Timeline and Sources. */
  function viewButtonsFor(id, theme) {
    if (!VIEWS || !id || !theme || (!cfg.sources && !cfg.timeline)) return;
    const s = section(null);
    s.className = 'atlas__section atlas__views';
    if (cfg.timeline) s.appendChild(button('button-quiet', 'Show in Timeline', () => showTimelinePanel(theme, id)));
    if (cfg.sources) s.appendChild(button('button-quiet', 'Show in Sources', () => showSourcesPanel(theme, id)));
  }

  function backToTheme(theme) {
    dom.panelBody.appendChild(button('button-quiet atlas__back', '← ' + (theme.label || 'Back to the theme'), () => select(theme, false)));
  }

  /**
   * Who said what in one theme: papers, agents and web sources, paged. With
   * a claim, its source is marked, reading up to FIND_PAGES pages for it.
   */
  function showSourcesPanel(theme, claimId) {
    clearPanel('Sources · ' + (theme.label || 'Untitled'));
    viewOpen = true;
    backToTheme(theme);
    setPanelStatus('Loading sources…');
    const signal = signalFor('panel');
    const box = section(null);
    const map = pickedMap();
    let all = [];
    let pages = 0;
    let wanted = null;
    let retired = false;
    let here = null;
    let noPeople = false;
    const draw = (next) => {
      while (box.firstChild) box.removeChild(box.firstChild);
      here = null;
      const groups = VIEWS.sourceGroups(all);
      if (!groups.length) box.appendChild(el('p', 'small muted', 'No sources you can read in this theme.'));
      if (noPeople) box.appendChild(el('p', 'small muted', 'Some of the people these agents filed for could not be looked up in time.'));
      for (const g of groups) {
        box.appendChild(el('h4', 'small', g.title));
        const ul = el('ul', 'atlas__list');
        for (const it of g.items) {
          const li = el('li');
          li.appendChild(sourceName(it));
          li.appendChild(el('span', 'small muted', ' · ' + VIEWS.countWords(it.count)));
          if (it.detail) li.appendChild(el('div', 'small muted', it.detail));
          if (it.filedFor) li.appendChild(filedForLine(it.filedFor));
          if (wanted && it.key === wanted) {
            here = li;
            li.className = 'atlas__source--here';
            li.setAttribute('aria-current', 'true');
            li.appendChild(el('div', 'small', 'The claim you followed is counted here.'));
          }
          ul.appendChild(li);
        }
        box.appendChild(ul);
      }
      if (next) box.appendChild(button('button-quiet', 'Show more sources', () => load(next)));
    };
    const load = async (after) => {
      const url = VIEWS.sourcesUrl(cfg.sources, theme.id, after, map);
      if (!url) return;
      try {
        const body = await getJSON(url, signal);
        setPanelStatus('');
        all = all.concat(Array.isArray(body.sources) ? body.sources : []);
        noPeople = noPeople || body.people_unavailable === true;
        pages += 1;
        draw(body.next);
        if (claimId && !wanted) {
          setPanelStatus(retired ? 'That claim is no longer current, so it is not counted here.' : 'The source of that claim is not available.');
        }
        if (!wanted) return;
        if (here) here.scrollIntoView({ block: 'nearest' });
        else if (body.next && pages < FIND_PAGES) await load(body.next);
        else setPanelStatus('The source of that claim is not among the sources listed so far.');
      } catch (e) {
        if (isAbort(e)) return;
        setPanelStatus('');
        unavailable(box, e.message, () => showSourcesPanel(theme, claimId));
      }
    };
    const start = async () => {
      if (claimId) {
        writeViewHash('sources', claimId);
        try {
          const body = await getJSON(cfg.claim + encodeURIComponent(claimId), signal);
          const prov = body.provenance;
          // The list counts current claims only.
          retired = Boolean(body.claim && body.claim.is_current === false);
          wanted = !retired && prov && prov.status === 'ok' ? VIEWS.overviewSourceKey(prov.data) : null;
        } catch (e) {
          if (isAbort(e)) return;
        }
      }
      await load(null);
    };
    start();
  }

  /** "Filed for" and the people behind an agent's claims, each a profile link. */
  function filedForLine(filedFor) {
    const line = el('div', 'small muted', 'Filed for ');
    filedFor.people.forEach((p, i) => {
      if (i) line.appendChild(document.createTextNode(', '));
      line.appendChild(p.href ? link(p.href, p.label) : document.createTextNode(p.label));
    });
    if (filedFor.more) line.appendChild(document.createTextNode(' and perhaps others'));
    return line;
  }

  /** A source's name: a DOI link, a link to its agent page, or plain text. */
  function sourceName(it) {
    if (it.href && it.external && doiHref(it.href)) {
      const a = el('a', null, it.label);
      a.setAttribute('href', doiHref(it.href));
      a.setAttribute('rel', 'noopener noreferrer');
      a.setAttribute('target', '_blank');
      return a;
    }
    if (it.href && !it.external) return link(it.href, it.label);
    return el('span', null, it.label);
  }

  const SVG_NS = 'http://www.w3.org/2000/svg';
  /** One lane is `lane` high; with lanes per source each is `row` high. */
  const TL = { width: 560, pad: 18, lane: 104, row: 48, foot: 28, tail: 18 };

  function svgEl(tag, attrs, text) {
    const e = document.createElementNS(SVG_NS, tag);
    for (const k of Object.keys(attrs || {})) e.setAttribute(k, String(attrs[k]));
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }

  function toneColour(tone) {
    if (tone === 'support') return colours.accent;
    if (tone === 'oppose') return colours.critical;
    return colours.muted;
  }

  /**
   * The lanes of `tl` over the range in view: ticks, lane names pinned to
   * the left, arcs from earlier to later claims (the selected claim's strong,
   * the rest dimmed), then the dots. `pick` selects a claim.
   */
  function drawTimeline(box, tl, pick) {
    const bySource = tl.lanes === 'source' ? VIEWS.sourceLanes(tl.page.claims, tl.sources) : null;
    const rows = bySource ? bySource.lanes : [null];
    const row = bySource ? TL.row : TL.lane;
    const laneY = (i) => (i + 1) * row;
    const floor = laneY(rows.length - 1);
    const axis = floor + TL.foot;
    const lay = VIEWS.timelineLayout(tl.page.claims, tl.page.links, {
      width: TL.width,
      pad: TL.pad,
      maxRise: row - 16,
      maxTicks: 6,
      range: tl.range,
      laneOf: bySource ? bySource.laneOf : null,
    });
    const svg = svgEl('svg', {
      class: 'atlas__timeline',
      viewBox: '0 0 ' + TL.width + ' ' + (axis + TL.tail),
      role: 'group',
      'aria-label': 'Claims by filing date',
    });
    rows.forEach((lane, i) => {
      const y = laneY(i);
      svg.appendChild(svgEl('line', { x1: 0, y1: y, x2: TL.width, y2: y, stroke: colours.outline, 'stroke-width': 0.5 }));
      if (!lane) return;
      const words = lane.label.length > 60 ? lane.label.slice(0, 59) + '…' : lane.label;
      const name = svgEl('text', { x: 2, y: y - row + 14, class: 'atlas__timeline-lane', fill: colours.label }, words);
      name.appendChild(svgEl('title', null, lane.label));
      svg.appendChild(name);
    });
    for (const t of lay.ticks) {
      const x = t.x;
      svg.appendChild(svgEl('line', { x1: x, y1: floor + 4, x2: x, y2: axis - 10, stroke: colours.muted, 'stroke-width': 0.5 }));
      svg.appendChild(svgEl('text', { x, y: axis + 4, 'text-anchor': 'middle', class: 'atlas__timeline-tick', fill: colours.muted }, t.label));
    }
    // A nested svg clips, so an arc to a claim outside the range ends at the edge.
    const arcs = svgEl('svg', { x: 0, y: 0, width: TL.width, height: floor + 2, class: 'atlas__timeline-arcs' });
    for (const a of lay.arcs) {
      const y1 = laneY(a.lane1);
      const y2 = laneY(a.lane2);
      const strong = a.from === tl.selected || a.to === tl.selected;
      const path = svgEl('path', {
        d: 'M ' + a.x1 + ' ' + y1 + ' Q ' + (a.x1 + a.x2) / 2 + ' ' + (Math.min(y1, y2) - 2 * a.rise) + ' ' + a.x2 + ' ' + y2,
        fill: 'none',
        stroke: toneColour(a.tone),
        'stroke-width': strong ? 2 : 1.2,
        'stroke-opacity': strong ? 1 : tl.selected ? 0.25 : 0.75,
      });
      path.appendChild(svgEl('title', null, a.relationship));
      arcs.appendChild(path);
    }
    svg.appendChild(arcs);
    let selectedDot = null;
    for (const d of lay.dots) {
      const chosen = d.id === tl.selected;
      const dot = svgEl('circle', {
        cx: d.x,
        cy: laneY(d.lane),
        r: chosen ? 6.5 : 4.5,
        fill: fillFor(d.truth),
        stroke: chosen ? colours.accent : colours.outline,
        'stroke-width': chosen ? 2 : 0.5,
        class: 'atlas__timeline-dot',
        tabindex: 0,
        role: 'button',
        'aria-pressed': chosen ? 'true' : 'false',
        'aria-label': d.label,
      });
      dot.appendChild(svgEl('title', null, VIEWS.dayLabel(new Date(d.t).toISOString()) + ' · ' + d.label));
      dot.addEventListener('click', () => pick(d.id));
      dot.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          pick(d.id);
        }
      });
      if (chosen) selectedDot = dot;
      svg.appendChild(dot);
    }
    box.appendChild(svg);
    if (bySource) {
      const names = el('ul', 'atlas__list small');
      for (const lane of bySource.lanes) {
        const li = el('li');
        li.appendChild(sourceName(lane));
        li.appendChild(el('span', 'small muted', ' · ' + lane.count + ' of the claims loaded'));
        names.appendChild(li);
      }
      box.appendChild(names);
    }
    const ul = el('ul', 'atlas__list');
    for (const d of lay.dots) {
      const li = el('li');
      li.appendChild(button('atlas__item', VIEWS.dayLabel(new Date(d.t).toISOString()) + ' · ' + d.label, () => followClaim(d.id)));
      ul.appendChild(li);
    }
    box.appendChild(ul);
    return selectedDot;
  }

  /**
   * One theme's claims by filing date, with the links among them, paged.
   * With a claim, the view selects and frames it: it is looked for in up to
   * FIND_PAGES pages from the start, then in as many from its own filing time.
   */
  function showTimelinePanel(theme, claimId) {
    clearPanel('Timeline · ' + (theme.label || 'Untitled'));
    viewOpen = true;
    backToTheme(theme);
    setPanelStatus('Loading the timeline…');
    const signal = signalFor('panel');
    const controls = section(null);
    controls.className = 'atlas__section atlas__views';
    controls.hidden = true;
    const box = section(null);
    const map = pickedMap();
    const tl = { page: { claims: [], links: [] }, range: null, lanes: 'one', sources: null, selected: null };
    let from = null;
    let next = null;
    let truncated = false;
    let across = true;
    let pages = 0;
    let asking = false;

    const full = () => VIEWS.timeRange(tl.page.claims);
    const view = () => tl.range || full();
    const move = (to) => {
      tl.range = to;
      draw();
    };
    const pick = (id) => {
      tl.selected = id;
      tl.range = VIEWS.frameRange(tl.page.claims, tl.page.links, id) || tl.range;
      writeViewHash('timeline', id);
      const dot = draw();
      if (dot) dot.focus();
    };
    const draw = () => {
      while (box.firstChild) box.removeChild(box.firstChild);
      controls.hidden = !tl.page.claims.length;
      if (!tl.page.claims.length) {
        box.appendChild(el('p', 'small muted', 'No current claims you can read in this theme.'));
        return null;
      }
      const v = view();
      const day = (t) => VIEWS.dayLabel(new Date(t).toISOString());
      box.appendChild(el('p', 'small muted', day(v.min) + ' to ' + day(v.max)));
      const chosen = tl.selected ? tl.page.claims.find((c) => c.id === tl.selected) : null;
      if (chosen) {
        const p = el('p', 'small', chosen.label + ' ');
        p.appendChild(button('button-quiet', 'Show on the map', () => followClaim(chosen.id)));
        box.appendChild(p);
      }
      const dot = drawTimeline(box, tl, pick);
      const notes = [];
      if (truncated) notes.push('Not every link between these claims is drawn.');
      if (!across && (pages > 1 || next)) notes.push('Links are drawn within each page of claims, not between pages.');
      if (from) notes.push('Starts at the claim you followed; earlier claims are not loaded.');
      for (const n of notes) box.appendChild(el('p', 'small muted', n));
      if (from) box.appendChild(button('button-quiet', 'Show from the start', () => showTimelinePanel(theme)));
      if (next) box.appendChild(button('button-quiet', 'Show later claims', () => more()));
      if (tl.lanes === 'source' && !asking && VIEWS.sourceLanes(tl.page.claims, tl.sources).lanes.some((l) => l.key === 'unknown')) {
        box.appendChild(
          button('button-quiet', 'Look up the missing sources again', () => {
            // Still null when the first lookup failed: nothing was asked yet.
            if (tl.sources) tl.sources.tried = new Set(tl.sources.byClaim.keys());
            askSources();
          }),
        );
      }
      return dot;
    };
    /** Read the next page; the caller draws. */
    const load = async () => {
      const url = VIEWS.timelineUrl(cfg.timeline, theme.id, next, from, map);
      if (!url) return;
      const body = await getJSON(url, signal);
      tl.page = VIEWS.mergePages(tl.page, body);
      next = body.next || null;
      pages += 1;
      truncated = truncated || body.links_truncated === true;
      across = across && body.links_across_pages === true;
    };
    const failed = (e) => {
      if (isAbort(e)) return;
      setPanelStatus('');
      unavailable(box, e.message, () => showTimelinePanel(theme, claimId));
    };
    const more = async () => {
      try {
        await load();
        tl.range = null;
        draw();
        if (tl.lanes === 'source') await askSources();
      } catch (e) {
        failed(e);
      }
    };
    /** Ask for the sources of the loaded claims, a bounded batch at a time. */
    const askSources = async () => {
      if (asking) return;
      asking = true;
      setPanelStatus('Looking up sources…');
      let trouble = '';
      try {
        for (;;) {
          const ids = VIEWS.laneIdsToAsk(tl.page.claims, tl.sources);
          if (!ids.length || tl.lanes !== 'source') break;
          const body = await getJSON(VIEWS.laneSourcesUrl(cfg.laneSources, ids), signal);
          tl.sources = VIEWS.mergeLaneSources(tl.sources, body, ids);
          if (body.stopped === true) {
            trouble = 'The lookup stopped early, so not every source was asked for. Try again in a moment.';
            break;
          }
          if (!(body.claims || []).length) {
            trouble = 'Some sources could not be looked up.';
            break;
          }
          draw();
        }
      } catch (e) {
        if (isAbort(e)) return;
        trouble = e.message;
      } finally {
        asking = false;
      }
      setPanelStatus(trouble);
      draw();
    };
    const has = () => tl.page.claims.some((c) => c.id === claimId);
    const find = async () => {
      do await load();
      while (claimId && !has() && next && pages < FIND_PAGES);
      if (!claimId || has() || !next) return;
      let body;
      try {
        body = await getJSON(cfg.claim + encodeURIComponent(claimId), signal);
      } catch (e) {
        // The pages already read are still worth showing.
        if (isAbort(e)) throw e;
        return;
      }
      const prov = body.provenance;
      const at = prov && prov.status === 'ok' ? Date.parse(prov.data.filed_at) : NaN;
      if (!Number.isFinite(at)) return;
      // `from` is inclusive. The step back only guards against rounding: a
      // Date holds milliseconds, and claims are filed to the microsecond.
      const kept = { page: tl.page, next, pages, truncated, across };
      from = new Date(at - 1).toISOString();
      tl.page = { claims: [], links: [] };
      next = null;
      pages = 0;
      truncated = false;
      across = true;
      try {
        await load();
      } catch (e) {
        // Nothing replaces the pages already read until the restart answers.
        tl.page = kept.page;
        ({ next, pages, truncated, across } = kept);
        from = null;
        throw e;
      }
      while (!has() && next && pages < FIND_PAGES) await load();
    };
    const start = async () => {
      try {
        await find();
      } catch (e) {
        if (!isAbort(e) && tl.page.claims.length) draw();
        failed(e);
        return;
      }
      setPanelStatus('');
      if (claimId && has()) {
        pick(claimId);
        return;
      }
      draw();
      if (claimId) setPanelStatus('That claim is not among the current claims this timeline could load.');
    };

    for (const [words, to] of [
      ['Zoom in', () => VIEWS.zoomRange(view(), full(), 2)],
      ['Zoom out', () => VIEWS.zoomRange(view(), full(), 0.5)],
      ['Earlier', () => VIEWS.panRange(view(), full(), -0.5)],
      ['Later', () => VIEWS.panRange(view(), full(), 0.5)],
      ['Whole range', () => null],
    ]) {
      controls.appendChild(button('button-quiet', words, () => move(to())));
    }
    if (cfg.laneSources) {
      const lanes = button('button-quiet', 'One lane per source', () => {
        tl.lanes = tl.lanes === 'source' ? 'one' : 'source';
        lanes.setAttribute('aria-pressed', tl.lanes === 'source' ? 'true' : 'false');
        draw();
        if (tl.lanes === 'source') askSources();
      });
      lanes.setAttribute('aria-pressed', 'false');
      controls.appendChild(lanes);
    }
    start();
  }

  /**
   * A 401 from the BFF: the panel becomes a sign-in link carrying the hash.
   * Later panel writes go to a detached element, so nothing replaces it.
   */
  function sessionExpired() {
    if (S.expired) return;
    S.expired = true;
    clearPanel('Your session has expired');
    const s = section(null);
    const a = link(cfg.login || '/', 'Sign in again', 'button');
    s.appendChild(a);
    carryHash(a, cfg.login);
    dom.panelBody = document.createElement('div');
    dom.panelTitle = null;
    dom.panelStatus = null;
  }

  // ---- finding a claim on the map ------------------------------------------

  async function ensureRegion(regionId) {
    let region = regionId ? S.regionsById.get(regionId) : null;
    if (!region && !regionId && S.root) region = S.root.children.find((c) => c.kind === 'unplaced');
    if (!region) return null;
    if (region.state !== 'ok') {
      region.state = 'idle';
      await loadRegion(region, false);
    }
    return region;
  }

  async function ensureTheme(themeId, regionId) {
    let theme = S.themesById.get(themeId);
    if (!theme && S.mode === 'layout') {
      const region = await ensureRegion(regionId);
      let pages = 0;
      while (region && !S.themesById.get(themeId) && region.next && pages < FIND_PAGES) {
        await loadRegion(region, true);
        pages += 1;
      }
      theme = S.themesById.get(themeId);
    }
    if (!theme) return null;
    if (theme.state !== 'ok') {
      theme.state = 'idle';
      await loadTheme(theme, false);
    }
    return theme;
  }

  /** The loaded theme a resolve answer places its claim in, or null. */
  async function resolvedTheme(res) {
    if (S.run && res.run_id && res.run_id !== S.run) {
      // The claim was placed on a newer run than the one pinned: reload
      // the latest top level once (without re-following the hash).
      await loadTop(null, false);
    }
    const themeId = res.theme ? uuid(res.theme.id) : null;
    return themeId ? ensureTheme(themeId, uuid(res.region_id)) : null;
  }

  /**
   * A #tc- or #xc- link: the claim's theme on the map, then the claim in its
   * Timeline or Sources. With a map list the picked map's own lookup says
   * which theme holds the claim, and a claim it does not draw opens nothing.
   * A page that does not offer the view (no route, or a map list without the
   * lookup) shows the claim on the map instead and says so.
   */
  async function goToView(res, view) {
    const offered = VIEWS && cfg[view] && (!NS.on || cfg.claimLeaf);
    const claimId = uuid(res.claim_id);
    if (!offered || !claimId) {
      const lead = 'The ' + (view === 'timeline' ? 'Timeline' : 'Sources') + ' view is not offered here, so the link goes to the claim on the map.';
      noticeLead = lead;
      setNotice('');
      try {
        await goToResolved(res);
      } finally {
        if (noticeLead === lead) noticeLead = '';
      }
      return;
    }
    let theme = await resolvedTheme(res);
    if (NS.on) {
      const map = NS.map;
      const place = await NESTED.lookupClaimLeaf((url) => getJSON(url, signalFor('resolve')), cfg.claimLeaf, map, NS.hierarchy, claimId);
      // The viewer picked another map while this one was asked.
      if (NS.map !== map) return;
      const landing = NESTED.coldClaimHome(theme, place, (id) => S.themesById.get(id));
      if (!landing.home) {
        if (theme) select(theme, true);
        setNotice(landing.notice);
        return;
      }
      theme = landing.home;
    }
    if (!theme) {
      setNotice('This claim is not on the map yet.');
      return;
    }
    select(theme, true);
    if (view === 'timeline') showTimelinePanel(theme, claimId);
    else showSourcesPanel(theme, claimId);
  }

  /** resolve → region → theme → up to three claim pages → select. */
  async function goToResolved(res) {
    const claimId = uuid(res.claim_id);
    if (!claimId) return;
    const theme = await resolvedTheme(res);
    if (!theme) {
      setNotice('This claim is not on the map yet.');
      return;
    }
    if (NS.on) {
      await goToNestedClaim(theme, claimId);
      return;
    }
    let pages = 0;
    let claim = (theme.children || []).find((c) => c.id === claimId);
    while (!claim && theme.next && pages < FIND_PAGES - 1) {
      await loadTheme(theme, true);
      pages += 1;
      claim = (theme.children || []).find((c) => c.id === claimId);
    }
    if (!claim) {
      claim = makeNode('claim', {
        id: claimId,
        key: 'c-' + simple(claimId),
        label: 'Not among the closest ' + (theme.children || []).length,
        parent: theme,
        pinned: true,
        x: theme.x + theme.r * 0.97,
        y: theme.y,
        r: theme.r / 30,
      });
      theme.children = (theme.children || []).concat([claim]);
    }
    select(claim, true);
  }

  /**
   * A claim inside a nested theme: fly to the leaf that draws it. A leaf
   * already fetched on this map and hierarchy answers first; otherwise the
   * claim-to-leaf route names the leaf, which is fetched with its breadcrumb
   * chain. The route's one not-found answer means the claim is not on this
   * map. Never a stand-in node.
   */
  async function goToNestedClaim(theme, claimId) {
    if (theme.offMap) {
      select(theme, true);
      setNotice('That claim’s theme is not on the map you picked.');
      return;
    }
    const prefix = NESTED.levelKey(NS.map, NS.hierarchy, '');
    const leaves = [];
    for (const [k, d] of NS.resolved) if (k.startsWith(prefix) && d.theme_id === theme.id) leaves.push(d);
    let doc = NESTED.findClaimLeaf(leaves, claimId);
    let home = theme;
    if (!doc && !cfg.claimLeaf) {
      // A page without the lookup (the fixture preview) cannot ask.
      select(theme, true);
      setNotice('That claim is in this theme, in a group that is not open yet: zoom in to find it.');
      return;
    }
    if (!doc) {
      let place;
      try {
        place = await NESTED.lookupClaimLeaf((url) => getJSON(url, signalFor('resolve')), cfg.claimLeaf, NS.map, NS.hierarchy, claimId);
      } catch (e) {
        if (isAbort(e)) return;
        select(theme, true);
        setNotice(e.message);
        return;
      }
      const landing = NESTED.coldClaimHome(theme, place, (id) => S.themesById.get(id));
      if (!landing.home) {
        select(theme, true);
        setNotice(landing.notice);
        return;
      }
      home = landing.home;
      markWanted(place.level_id);
      try {
        doc = await fetchLevel(place.level_id, 'leaf', NS.hierarchy);
      } catch (e) {
        unmarkWanted(place.level_id);
        if (isAbort(e)) return;
        select(home, true);
        setNotice(e.message);
        return;
      }
    }
    // attachChain says why when it cannot attach the chain.
    const leaf = await attachChain(home, doc);
    const node = leaf && leaf.childById ? leaf.childById.get(claimId) : null;
    if (node) {
      select(node, true);
      return;
    }
    select(leaf || home, true);
    if (leaf && leaf.levelId === doc.level_id) setNotice('The map changed: that claim is no longer in the group that drew it.');
  }

  async function followClaim(id) {
    noticeLead = '';
    const key = 'c-' + simple(id);
    try {
      const res = await getJSON(cfg.resolve + encodeURIComponent(key), signalFor('resolve'));
      await goToResolved(res);
    } catch (e) {
      if (isAbort(e)) return;
      setNotice(
        e.status === 404
          ? 'This link points to something you cannot see, or that no longer exists.'
          : e.message,
      );
    }
  }

  async function themeDirectory() {
    if (S.themeDirectory) return S.themeDirectory;
    try {
      const body = await getJSON(cfg.themes);
      S.themeDirectory = (body.themes || []).map((t) => uuid(t.id)).filter(Boolean);
    } catch (e) {
      S.themeDirectory = [];
    }
    return S.themeDirectory;
  }

  /** Prototype #t- links: a theme the viewer's own list holds, via its top claim. */
  async function followThemeKey(prefix) {
    const p = prefix.replace(/-/g, '');
    const match = (ids) => {
      const hits = ids.filter((id) => simple(id).startsWith(p));
      return hits.length === 1 ? hits[0] : null;
    };
    let themeId = match(Array.from(S.themesById.keys()));
    if (!themeId) themeId = match(await themeDirectory());
    const older = 'This theme link is from an older map.';
    if (!themeId) {
      setNotice(older);
      return;
    }
    if (NS.on) {
      // With a map list a theme link opens the theme on the picked map; its
      // claim list is the viewer's own, not the map's, so it is not read.
      const theme = await ensureTheme(themeId, null);
      if (theme) select(theme, true);
      else setNotice(older);
      return;
    }
    try {
      const body = await getJSON(withQuery(cfg.themeClaims + encodeURIComponent(themeId) + '/claims', { limit: 1 }));
      const first = (body.claims || [])[0];
      if (!first || !uuid(first.id)) {
        setNotice(older);
        return;
      }
      await followClaim(first.id);
    } catch (e) {
      if (!isAbort(e)) setNotice(older);
    }
  }

  async function followHash() {
    const hash = location.hash;
    if (!HASH_KEY.test(hash)) return;
    noticeLead = '';
    const view = VIEWS ? VIEWS.parseViewHash(hash) : null;
    const key = view ? view.key : hash.slice(1);
    if (key.startsWith('t-')) {
      await followThemeKey(key.slice(2));
      return;
    }
    if (!view && S.selected && S.selected.key === key) return;
    try {
      const res = await getJSON(cfg.resolve + encodeURIComponent(key), signalFor('resolve'));
      if (view) await goToView(res, view.view);
      else await goToResolved(res);
    } catch (e) {
      if (isAbort(e)) return;
      setNotice(
        e.status === 404
          ? 'This link points to something you cannot see, or that no longer exists.'
          : e.message,
      );
    }
  }

  // ---- search --------------------------------------------------------------

  const search = { timer: null, results: [], active: -1, next: null, q: '' };

  function closeResults() {
    if (!dom.results) return;
    dom.results.hidden = true;
    dom.input.setAttribute('aria-expanded', 'false');
    dom.input.removeAttribute('aria-activedescendant');
    search.active = -1;
  }

  function renderResults(append) {
    if (!append) while (dom.results.firstChild) dom.results.removeChild(dom.results.firstChild);
    search.results.forEach((r, i) => {
      if (append && document.getElementById('atlas-r-' + i)) return;
      const li = el('li', 'atlas__result');
      li.id = 'atlas-r-' + i;
      li.setAttribute('role', 'option');
      li.setAttribute('aria-selected', 'false');
      li.appendChild(el('span', null, r.label));
      const t = num(r.truth_value);
      if (t !== null) li.appendChild(el('span', 'atlas__result-meta', ' · truth ' + t.toFixed(2)));
      li.addEventListener('mousedown', (e) => {
        e.preventDefault();
        pick(i);
      });
      dom.results.appendChild(li);
    });
    const old = dom.results.querySelector('[data-role="more-results"]');
    if (old) old.remove();
    if (search.next) {
      const li = el('li', 'atlas__result small muted', 'More results');
      li.setAttribute('data-role', 'more-results');
      li.setAttribute('role', 'option');
      li.addEventListener('mousedown', (e) => {
        e.preventDefault();
        runSearch(true);
      });
      dom.results.appendChild(li);
    }
    if (!search.results.length) dom.results.appendChild(el('li', 'atlas__result small muted', 'No claims found.'));
    dom.results.hidden = false;
    dom.input.setAttribute('aria-expanded', 'true');
  }

  function setActive(i) {
    const items = dom.results.querySelectorAll('[role="option"]');
    if (!items.length) return;
    search.active = (i + items.length) % items.length;
    items.forEach((li, j) => li.setAttribute('aria-selected', j === search.active ? 'true' : 'false'));
    const cur = items[search.active];
    if (cur.id) dom.input.setAttribute('aria-activedescendant', cur.id);
  }

  async function runSearch(more) {
    const text = dom.input.value.trim();
    if (!text) {
      closeResults();
      return;
    }
    const theme = dom.inTheme && dom.inTheme.checked && S.currentTheme ? S.currentTheme.id : null;
    const url = withQuery(cfg.search, { q: text, theme, after: more ? search.next : null });
    try {
      const body = await getJSON(url, signalFor('search'));
      search.q = text;
      search.results = (more ? search.results : []).concat(body.results || []);
      search.next = body.next || null;
      renderResults(more);
    } catch (e) {
      if (isAbort(e)) return;
      while (dom.results.firstChild) dom.results.removeChild(dom.results.firstChild);
      dom.results.appendChild(el('li', 'atlas__result small muted', e.message));
      dom.results.hidden = false;
    }
  }

  function pick(i) {
    const r = search.results[i];
    if (!r || !uuid(r.claim_id)) return;
    closeResults();
    followClaim(r.claim_id);
  }

  if (dom.input && dom.results) {
    dom.input.addEventListener('input', () => {
      clearTimeout(search.timer);
      search.timer = setTimeout(() => runSearch(false), SEARCH_DEBOUNCE_MS);
    });
    dom.input.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        if (dom.results.hidden) runSearch(false);
        else setActive(search.active + 1);
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setActive(search.active - 1);
      } else if (e.key === 'Enter') {
        e.preventDefault();
        const items = dom.results.querySelectorAll('[role="option"]');
        const cur = items[search.active];
        if (cur && cur.getAttribute('data-role') === 'more-results') runSearch(true);
        else if (search.active >= 0) pick(search.active);
        else runSearch(false);
      } else if (e.key === 'Escape') {
        if (!dom.results.hidden) {
          e.preventDefault();
          closeResults();
        }
      }
    });
    dom.input.addEventListener('blur', () => setTimeout(closeResults, 150));
  }
  if (dom.searchForm) dom.searchForm.addEventListener('submit', (e) => e.preventDefault());
  if (dom.inTheme) dom.inTheme.addEventListener('change', () => dom.input.value.trim() && runSearch(false));

  document.addEventListener('keydown', (e) => {
    const t = e.target;
    const typing = t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.isContentEditable);
    if (e.key === '/' && !typing && dom.input) {
      e.preventDefault();
      dom.input.focus();
    } else if (e.key === 'Escape' && !typing && S.selected) {
      clearSelection();
    }
  });

  if (dom.structure) {
    dom.structure.addEventListener('change', () => {
      S.structure = dom.structure.checked;
      loadTop(S.run);
    });
  }

  // ---- start ---------------------------------------------------------------

  readColours();
  if (darkScheme) {
    const onScheme = () => {
      readColours();
      redraw();
    };
    if (darkScheme.addEventListener) darkScheme.addEventListener('change', onScheme);
    else if (darkScheme.addListener) darkScheme.addListener(onScheme);
  }
  if (window.ResizeObserver) new ResizeObserver(resize).observe(dom.stage);
  else window.addEventListener('resize', resize);
  initNested();
  resize();
  if (PREVIEW) {
    loadPreviewTop();
  } else {
    window.addEventListener('hashchange', followHash);
    loadTop(null);
  }
})();
