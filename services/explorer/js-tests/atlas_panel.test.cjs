// Behaviour of the Atlas side panel: static/atlas.js itself, run whole over a
// small stand-in DOM and made-up /bff/atlas answers.
// Run from services/explorer:  node --test js-tests/atlas_panel.test.cjs
// Plain node:test, no dependencies. Nothing is laid out or painted: animation
// frames never run, so this covers what the panel asks for and says, not how
// it looks.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SCRIPTS = ['color', 'interpolate', 'ease', 'hierarchy', 'dispatch', 'timer', 'quadtree', 'force']
  .map((m) => 'vendor/d3-' + m + '.min.js')
  .concat(['atlas_nested.js', 'atlas_views.js', 'atlas.js'])
  .map((f) => new vm.Script(fs.readFileSync(path.join(__dirname, '../static', f), 'utf8'), { filename: f }));

const uid = (n) => '00000000-0000-4000-8000-' + String(n).padStart(12, '0');
const simple = (n) => uid(n).replace(/-/g, '');
const THEME = uid(900000);
const REGION = uid(900001);
const RUN = uid(900002);
const AGENT = uid(900003);
const DAY = 86400000;
const filed = (n) => new Date(Date.UTC(2020, 0, 1) + n * DAY).toISOString();

// ---- the stand-in DOM ------------------------------------------------------

class El {
  constructor(tag) {
    Object.assign(this, { tagName: String(tag).toUpperCase(), children: [], parent: null, attrs: {}, listeners: {}, own: '', className: '', hidden: false, style: {}, clientWidth: 800, clientHeight: 600 });
    this.classList = { add() {}, remove() {}, toggle() {}, contains: () => false };
  }
  get firstChild() { return this.children[0] || null; }
  get textContent() { return this.own + this.children.map((c) => c.textContent).join(''); }
  set textContent(v) { this.children = []; this.own = String(v); }
  appendChild(c) { this.children.push(c); c.parent = this; return c; }
  removeChild(c) { this.children = this.children.filter((x) => x !== c); return c; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); }
  click() { for (const fn of this.listeners.click || []) fn({ preventDefault() {} }); }
  focus() {}
  scrollIntoView() {}
  getContext() { return new Proxy({}, { get: () => () => ({ width: 0 }), set: () => true }); }
  all() { return this.children.flatMap((c) => [c].concat(c.all())); }
  querySelectorAll(sel) { const m = /^\[data-role="(.+)"\]$/.exec(sel); return m ? this.all().filter((e) => e.attrs['data-role'] === m[1]) : []; }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}

/** Let every answer that is ready arrive. */
const settle = async () => {
  for (let i = 0; i < 60; i++) await new Promise((r) => setImmediate(r));
};

/**
 * Open /atlas`hash` with `count` claims in one theme, claim n filed on day n.
 * `opts.answer(url)` may answer first: a body, {status, body}, or a promise.
 */
async function open(hash, opts) {
  const { count = 100, answer = () => undefined, maps = null } = opts || {};
  const root = new El('div');
  for (const role of ['stage', 'canvas', 'notice', 'caption', 'crumbs', 'panel-title', 'panel-status', 'panel-body', 'map', 'map-picker']) {
    root.appendChild(new El('div')).setAttribute('data-role', role);
  }
  const attrs = { 'atlas-mode': 'signed-in', 'layout-url': '/b/layout', 'theme-claims-prefix': '/b/theme/', 'claim-prefix': '/b/claim/', 'links-url': '/b/links', 'search-url': '/b/search', 'resolve-prefix': '/b/resolve/', 'themes-url': '/b/themes', 'login-url': '/login', 'sources-url': '/b/sources', 'timeline-url': '/b/timeline', 'timeline-sources-url': '/b/lanes', 'atlas-claim-leaf-url': '/b/leaf/' };
  if (maps) attrs['atlas-maps'] = JSON.stringify(maps);
  for (const [k, v] of Object.entries(attrs)) root.setAttribute('data-' + k, v);

  const claims = Array.from({ length: count }, (_, i) => ({ id: uid(i + 1), label: 'Claim ' + (i + 1), truth_value: 0.5, created_at: filed(i + 1) }));
  const region = { id: REGION, label: 'Region', x: 0, y: 0, r: 300, theme_count: 1, member_count: count };
  const run = { run_id: RUN, stale: false, extent: 1000 };
  const usual = (u) => {
    const tail = u.pathname.split('/').pop();
    if (u.pathname === '/b/layout') {
      return u.searchParams.get('region')
        ? { mode: 'layout', run, region, themes: [{ id: THEME, label: 'A theme', region_id: REGION, x: 0, y: 0, member_count: count }], links: [], next: null }
        : { mode: 'layout', run, regions: [region], links: [], unplaced_theme_count: 0, next: null };
    }
    if (u.pathname.startsWith('/b/theme/')) return { claims: [], next: null };
    if (u.pathname.startsWith('/b/resolve/')) {
      const h = tail.slice(2);
      const id = [h.slice(0, 8), h.slice(8, 12), h.slice(12, 16), h.slice(16, 20), h.slice(20)].join('-');
      return { kind: 'claim', claim_id: id, theme: { id: THEME }, region_id: REGION, run_id: RUN };
    }
    if (u.pathname.startsWith('/b/claim/')) {
      return { claim: { id: tail, content: 'x', is_current: true, theme: { id: THEME } }, provenance: { status: 'ok', data: { source: 'agent', filed_at: filed(Number(tail.slice(-12))), filed_by: { agent: { id: AGENT }, human: null }, corroborated_by: [] } } };
    }
    if (u.pathname === '/b/timeline') {
      const from = u.searchParams.get('from');
      const list = claims.filter((c) => !from || c.created_at >= from);
      const at = Number(u.searchParams.get('after') || 0);
      return { claims: list.slice(at, at + 100), links: [], links_truncated: false, next: at + 100 < list.length ? String(at + 100) : null };
    }
    if (u.pathname === '/b/lanes') {
      const ids = u.searchParams.get('ids').split(',');
      return { claims: ids.map((id) => ({ id, source: 'agent:' + AGENT })), sources: [{ key: 'agent:' + AGENT, kind: 'agent', id: AGENT, name: 'An agent' }], unavailable: [], stopped: false };
    }
    if (u.pathname === '/b/sources') return { sources: [{ kind: 'agent', agent: { id: AGENT, display_name: 'An agent' }, id: AGENT, name: 'An agent', claim_count: 1 }], next: null };
    return { status: 404, body: { error: 'not_found', message: 'Not found.' } };
  };

  const asked = [];
  const location = { origin: 'http://atlas.test', pathname: '/atlas', search: '', hash };
  const window = {
    AbortController, URL, console, setTimeout, clearTimeout, performance, location,
    history: { replaceState: (_s, _t, url) => { location.hash = new URL(url, location.origin).hash; } },
    document: {
      documentElement: new El('html'),
      getElementById: (id) => (id === 'atlas' ? root : null),
      querySelector: () => null,
      createElement: (t) => new El(t),
      createElementNS: (_ns, t) => new El(t),
      createTextNode: (t) => { const e = new El('#text'); e.textContent = t; return e; },
      addEventListener() {},
    },
    getComputedStyle: () => ({ getPropertyValue: () => '' }),
    setInterval: () => 0,
    clearInterval() {},
    requestAnimationFrame: () => 0,
    cancelAnimationFrame() {},
    addEventListener() {},
    fetch: (url, init) => new Promise((resolve, reject) => {
      const signal = init && init.signal;
      const stop = () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' }));
      if (signal && signal.aborted) return stop();
      if (signal) signal.addEventListener('abort', stop);
      asked.push(url);
      const u = new URL(url, location.origin);
      Promise.resolve(answer(u)).then((own) => {
        const a = own === undefined ? usual(u) : own;
        const status = a.status >= 400 ? a.status : 200;
        resolve({ status, ok: status === 200, json: async () => (status === 200 ? a : a.body) });
      });
    }),
  };
  window.window = window;
  const context = vm.createContext(window);
  for (const s of SCRIPTS) s.runInContext(context);
  await settle();
  const role = (r) => root.querySelector('[data-role="' + r + '"]');
  return {
    hash: () => location.hash,
    title: () => role('panel-title').textContent,
    status: () => role('panel-status').textContent,
    notice: () => role('notice').textContent,
    text: () => role('panel-body').textContent,
    dots: () => role('panel-body').all().filter((e) => e.attrs.class === 'atlas__timeline-dot'),
    arcs: () => role('panel-body').all().filter((e) => e.tagName === 'PATH'),
    links: () => role('panel-body').all().filter((e) => e.tagName === 'A').map((e) => [e.textContent, e.attrs.href]),
    pick: async (key) => {
      const picker = role('map');
      picker.value = key;
      for (const fn of picker.listeners.change) fn();
      await settle();
    },
    asked: (p) => asked.filter((u) => u.startsWith(p)),
    has: (label) => role('panel-body').all().some((e) => e.tagName === 'BUTTON' && e.textContent === label),
    press: async (label) => {
      const b = role('panel-body').all().find((e) => e.tagName === 'BUTTON' && e.textContent === label);
      assert.ok(b, 'a button "' + label + '" in: ' + role('panel-body').textContent.slice(0, 300));
      b.click();
      await settle();
    },
  };
}

/** Holds the answers to URLs under `prefix` until `release()`. */
function hold(prefix) {
  let release;
  const gate = new Promise((r) => { release = r; });
  return { answer: (u) => (u.pathname.startsWith(prefix) ? gate.then(() => undefined) : undefined), release: async () => { release(); await settle(); } };
}

const selected = (page) => page.dots().filter((d) => d.attrs['aria-pressed'] === 'true').map((d) => d.attrs['aria-label']);
const DOWN = { status: 503, body: { error: 'unavailable', message: 'The API is unavailable.' } };
const BACK = '← A theme';
const LANES = 'One lane per source';
const AGAIN = 'Look up the missing sources again';

// ---- leaving a view --------------------------------------------------------

test('leaving the Timeline stops the source lookups', async () => {
  const slow = hold('/b/lanes');
  const page = await open('#tc-' + simple(49), { answer: slow.answer });
  assert.deepEqual(selected(page), ['Claim 49']);
  await page.press(LANES);
  assert.equal(page.asked('/b/lanes').length, 1);
  await page.press(BACK);
  await slow.release();
  assert.equal(page.asked('/b/lanes').length, 1, 'no lookup after the viewer left');
  assert.equal(page.status(), '');
  assert.equal(page.title(), 'A theme');
});

test('a Timeline that loads after the viewer left does not write its link', async () => {
  const slow = hold('/b/timeline');
  const page = await open('#tc-' + simple(49), { answer: slow.answer });
  assert.equal(page.title(), 'Timeline · A theme');
  await page.press(BACK);
  const left = page.hash();
  assert.notEqual(left, '#tc-' + simple(49));
  await slow.release();
  assert.equal(page.hash(), left);
  assert.equal(page.title(), 'A theme');
  assert.equal(page.status(), '');
});

test('leaving Sources stops the search for the claim’s source', async () => {
  const slow = hold('/b/claim/');
  const page = await open('#xc-' + simple(49), { answer: slow.answer });
  await page.press(BACK);
  await slow.release();
  assert.equal(page.asked('/b/sources').length, 0);
  assert.equal(page.status(), '');
});

/** A theme's claims in two pages, the answer to `held(url)` kept back. */
function themePages(held) {
  let release;
  const gate = new Promise((done) => { release = done; });
  const page = (from, next) => ({ claims: Array.from({ length: 50 }, (_, i) => ({ id: uid(from + i), label: 'Core ' + (from + i), truth_value: 0.5, rank: from + i })), next });
  return {
    answer: (u) => {
      if (!u.pathname.startsWith('/b/theme/')) return undefined;
      const body = u.searchParams.get('after') ? page(51, null) : page(1, 'p2');
      return held(u) ? gate.then(() => body) : body;
    },
    release: async () => { release(); await settle(); },
  };
}

test('claims that arrive late do not draw over an open Timeline or Sources', async () => {
  for (const [view, title] of [['Timeline', 'Timeline · A theme'], ['Sources', 'Sources · A theme']]) {
    // Frames never run here, so a retry is what starts the first load again.
    let failing = true;
    const slow = themePages(() => true);
    const page = await open('#tc-' + simple(49), { answer: (u) => (failing && u.pathname.startsWith('/b/theme/') ? DOWN : slow.answer(u)) });
    await page.press(BACK);
    failing = false;
    await page.press('Retry');
    assert.equal(page.asked('/b/theme/').length, 2);
    await page.press(view);
    const shown = page.text();
    await slow.release();
    assert.equal(page.title(), title);
    assert.equal(page.text(), shown);
    await page.press(BACK);
    assert.match(page.text(), /Core 1/, 'the claims are there on the way back');
  }
});

test('more claims that arrive late keep the Timeline, its picked claim and its link', async () => {
  const slow = themePages((u) => u.searchParams.get('after'));
  const page = await open('#tc-' + simple(49), { answer: slow.answer });
  await page.press(BACK);
  await page.press('Show more claims');
  await page.press('Timeline');
  page.dots()[48].click();
  await settle();
  assert.deepEqual(selected(page), ['Claim 49']);
  await slow.release();
  assert.equal(page.title(), 'Timeline · A theme');
  assert.deepEqual(selected(page), ['Claim 49']);
  assert.equal(page.hash(), '#tc-' + simple(49));
  await page.press(BACK);
  assert.match(page.text(), /Core 100/);
});

test('claims that arrive after the viewer left the view are shown', async () => {
  const slow = themePages((u) => u.searchParams.get('after'));
  const page = await open('#tc-' + simple(49), { answer: slow.answer });
  await page.press(BACK);
  await page.press('Show more claims');
  await page.press('Timeline');
  await page.press(BACK);
  assert.doesNotMatch(page.text(), /Core 100/);
  await slow.release();
  assert.match(page.text(), /Core 100/);
});

test('themes that arrive late do not draw over an open Links view', async () => {
  const other = { id: uid(900004), label: 'Other', x: 500, y: 0, r: 100, theme_count: 1, member_count: 5 };
  const region = { id: REGION, label: 'Region', x: 0, y: 0, r: 300, theme_count: 1, member_count: 5 };
  const run = { run_id: RUN, stale: false, extent: 1000 };
  let failing = true;
  let release;
  const gate = new Promise((done) => { release = done; });
  const page = await open('#tc-' + simple(49), {
    answer: (u) => {
      if (u.pathname === '/b/links') return { status: 'ok', total: 0, groups: [], next: null };
      if (u.pathname !== '/b/layout') return undefined;
      if (u.searchParams.get('region') && failing) return DOWN;
      if (u.searchParams.get('region')) return gate.then(() => ({ mode: 'layout', run, region, themes: [{ id: THEME, label: 'A theme', region_id: REGION, x: 0, y: 0, member_count: 5 }], links: [], next: null }));
      return { mode: 'layout', run, regions: [region, other], links: [{ a: REGION, b: other.id, total: 3 }], unplaced_theme_count: 0, next: null };
    },
  });
  await page.press('Region');
  failing = false;
  await page.press('Retry');
  await page.press('Other · 3');
  assert.match(page.title(), /^Links between/);
  release();
  await settle();
  assert.match(page.title(), /^Links between/);
});

test('more themes that arrive late, with no map run yet, do not draw over an open view', async () => {
  let release;
  const gate = new Promise((done) => { release = done; });
  const packed = (id, label, next) => ({ mode: 'packed', themes: [{ id, label, member_count: 5 }], next });
  const page = await open('', {
    answer: (u) => {
      if (u.pathname !== '/b/layout') return undefined;
      return u.searchParams.get('after') ? gate.then(() => packed(uid(900005), 'B theme', null)) : packed(THEME, 'A theme', 'p2');
    },
  });
  await page.press('Show more themes');
  await page.press('A theme');
  await page.press('Sources');
  release();
  await settle();
  assert.equal(page.title(), 'Sources · A theme');
});

// ---- the lookup of sources -------------------------------------------------

test('the lookup covers every loaded claim, a batch at a time', async () => {
  const page = await open('#tc-' + simple(49));
  await page.press(LANES);
  assert.equal(page.asked('/b/lanes').length, 4);
  assert.match(page.text(), /An agent · 100 of the claims loaded/);
  assert.equal(page.status(), '');
  assert.ok(!page.has(AGAIN));
});

test('an answer that stopped early ends the lookup across batches and says so', async () => {
  let overloaded = true;
  const page = await open('#tc-' + simple(49), {
    answer: (u) => {
      if (u.pathname !== '/b/lanes' || !overloaded) return undefined;
      const ids = u.searchParams.get('ids').split(',');
      return { claims: ids.slice(0, 3).map((id) => ({ id, source: 'agent:' + AGENT })), sources: [{ key: 'agent:' + AGENT, kind: 'agent', id: AGENT, name: 'An agent' }], unavailable: ids.slice(3), stopped: true };
    },
  });
  await page.press(LANES);
  assert.equal(page.asked('/b/lanes').length, 1, 'no second batch');
  assert.match(page.status(), /stopped early/);
  assert.match(page.text(), /An agent · 3 of the claims loaded/, 'what was answered is kept');

  overloaded = false;
  await page.press(AGAIN);
  const next = new URL(page.asked('/b/lanes')[1], 'http://atlas.test').searchParams.get('ids').split(',');
  assert.equal(next[0], uid(26), 'the retry starts with the claims not sent yet');
  assert.match(page.text(), /An agent · 100 of the claims loaded/);
  assert.equal(page.status(), '');
});

test('claims the viewer cannot read do not stop the lookup; a batch with no answer does', async () => {
  const some = await open('#tc-' + simple(49), {
    answer: (u) => {
      if (u.pathname !== '/b/lanes') return undefined;
      const ids = u.searchParams.get('ids').split(',');
      return { claims: ids.slice(0, 1).map((id) => ({ id, source: 'agent:' + AGENT })), sources: [{ key: 'agent:' + AGENT, kind: 'agent', id: AGENT, name: 'An agent' }], unavailable: ids.slice(1), stopped: false };
    },
  });
  await some.press(LANES);
  assert.equal(some.asked('/b/lanes').length, 4);
  const none = await open('#tc-' + simple(49), {
    answer: (u) => (u.pathname === '/b/lanes' ? { claims: [], sources: [], unavailable: u.searchParams.get('ids').split(','), stopped: false } : undefined),
  });
  await none.press(LANES);
  assert.equal(none.asked('/b/lanes').length, 1);
  assert.match(none.status(), /could not be looked up/);
});

/**
 * /b/lanes as src/bff/atlas_lanes.rs answers it: claims are read three at a
 * time, and a group with one of `failing` in it is the last one read.
 */
function lanesRoute(failing, sourceless) {
  return (u) => {
    if (u.pathname !== '/b/lanes') return undefined;
    const ids = u.searchParams.get('ids').split(',');
    const found = [];
    let stopped = false;
    for (let i = 0; i < ids.length && !stopped; i += 3) {
      const group = ids.slice(i, i + 3);
      found.push(...group.filter((id) => !failing.includes(id) && !sourceless.includes(id)));
      stopped = group.some((id) => failing.includes(id));
    }
    return { claims: found.map((id) => ({ id, source: 'agent:' + AGENT })), sources: [{ key: 'agent:' + AGENT, kind: 'agent', id: AGENT, name: 'An agent' }], unavailable: ids.filter((id) => !found.includes(id)), stopped };
  };
}

/** Claims with a known source after the lookup and after each of `n` retries. */
async function retries(n, failing, sourceless) {
  const page = await open('#tc-' + simple(49), { answer: lanesRoute(failing.map(uid), sourceless.map(uid)) });
  const known = () => Number((/An agent · (\d+) of the claims loaded/.exec(page.text()) || [0, 0])[1]);
  await page.press(LANES);
  const out = [known()];
  for (let i = 0; i < n; i++) {
    await page.press(AGAIN);
    out.push(known());
  }
  assert.match(page.status(), /stopped early/);
  return out;
}

test('a claim that always fails does not hold up the other claims', async () => {
  assert.deepEqual(await retries(2, [1], []), [2, 99, 99]);
});

test('nor does one with claims without a source ahead of it', async () => {
  const known = await retries(4, [3], [1, 2]);
  assert.equal(known[0], 0, 'the first group brings nothing');
  assert.ok(known[1] >= 75, 'the claims not sent yet come first: ' + known);
  assert.equal(known[4], 97, 'all but the three: ' + known);
});

test('retries get past more claims without a source than one batch holds', async () => {
  const none = Array.from({ length: 30 }, (_, i) => i + 1);
  const page = await open('#tc-' + simple(49), { answer: lanesRoute([], none.map(uid)) });
  await page.press(LANES);
  assert.match(page.status(), /could not be looked up/);
  await page.press(AGAIN);
  assert.match(page.text(), /An agent · 70 of the claims loaded/);
});

// ---- finding the followed claim --------------------------------------------

test('a claim beyond the first pages restarts the Timeline at its filing time', async () => {
  const page = await open('#tc-' + simple(450), { count: 500 });
  const urls = page.asked('/b/timeline').map((u) => new URL(u, 'http://atlas.test').searchParams);
  assert.deepEqual(urls.map((p) => [p.get('after'), Boolean(p.get('from'))]), [[null, false], ['100', false], ['200', false], [null, true]]);
  const back = Date.parse(filed(450)) - Date.parse(urls[3].get('from'));
  assert.ok(back >= 0 && back <= 1000, 'starts at the claim, never after it: ' + back);
  assert.deepEqual(selected(page), ['Claim 450']);
  assert.equal(page.dots().length, 51, 'the earlier pages are gone');
  assert.equal(page.hash(), '#tc-' + simple(450));
  await page.press('Show from the start');
  assert.equal(page.dots().length, 100);
});

test('a failed read of the followed claim keeps the pages already loaded', async () => {
  const page = await open('#tc-' + simple(450), {
    count: 500,
    answer: (u) => (u.pathname.startsWith('/b/claim/') ? { status: 404, body: { error: 'not_found', message: 'Not found.' } } : undefined),
  });
  assert.equal(page.dots().length, 300);
  assert.match(page.status(), /not among the current claims/);
});

test('a failed restart at the followed claim keeps the pages already loaded and can be tried again', async () => {
  let down = true;
  const page = await open('#tc-' + simple(450), {
    count: 500,
    answer: (u) => (down && u.pathname === '/b/timeline' && u.searchParams.get('from') ? DOWN : undefined),
  });
  assert.equal(page.dots().length, 300);
  assert.match(page.text(), /The API is unavailable/);
  assert.doesNotMatch(page.text(), /Starts at the claim you followed/, 'these pages start at the beginning');
  await page.press('Show later claims');
  const last = new URL(page.asked('/b/timeline').pop(), 'http://atlas.test').searchParams;
  assert.deepEqual([last.get('after'), last.get('from')], ['300', null], 'paging goes on from the pages kept');
  assert.equal(page.dots().length, 400);

  const again = await open('#tc-' + simple(450), {
    count: 500,
    answer: (u) => (down && u.pathname === '/b/timeline' && u.searchParams.get('from') ? DOWN : undefined),
  });
  down = false;
  await again.press('Retry');
  assert.deepEqual(selected(again), ['Claim 450']);
});

test('a failed page of the search keeps the pages before it', async () => {
  const page = await open('#tc-' + simple(450), {
    count: 500,
    answer: (u) => (u.pathname === '/b/timeline' && u.searchParams.get('after') === '100' ? DOWN : undefined),
  });
  assert.equal(page.dots().length, 100);
  assert.match(page.text(), /The API is unavailable/);
  assert.ok(page.has('Retry'));
});

// ---- the followed claim's source -------------------------------------------

test('Sources marks the followed claim’s source only while the claim is current', async () => {
  const live = await open('#xc-' + simple(49));
  assert.match(live.text(), /The claim you followed is counted here/);
  const retired = await open('#xc-' + simple(49), {
    answer: (u) => (u.pathname.startsWith('/b/claim/')
      ? { claim: { id: uid(49), is_current: false }, provenance: { status: 'ok', data: { source: 'agent', filed_at: filed(49), filed_by: { agent: { id: AGENT }, human: null }, corroborated_by: [] } } }
      : undefined),
  });
  assert.doesNotMatch(retired.text(), /counted here/);
  assert.match(retired.text(), /An agent/, 'the list itself still loads');
  assert.match(retired.status(), /no longer current/);
});

const TEAM_KEY = 'team-' + simple(900020);
const ROOT = uid(900010);
/** Two maps, both drawing the theme; claims 1 to 5 sit in the root leaf of each. */
const MAPS = {
  schema_version: 1,
  maps: [[TEAM_KEY, 'team', uid(900020)], ['public', 'public', null]].map(([key, scope, group]) => ({
    key, scope, group_id: group, label: key, level_url: '/b/level/' + key + '/',
    themes: [{ theme_id: THEME, label: 'On ' + scope, claim_count: 5, roots: { meaning: ROOT, links: uid(900011) } }],
  })),
};
const placed = (u, extra) => {
  const team = u.pathname.includes('/' + TEAM_KEY + '/');
  return Object.assign({ schema_version: 1, map_scope: team ? 'team' : 'public', map_group_id: team ? uid(900020) : null, hierarchy: 'meaning', theme_id: THEME, level_id: ROOT }, extra);
};
/** The claim-to-leaf lookup and the leaf itself, as the picked map serves them. */
const onMap = (u) => {
  if (u.pathname.startsWith('/b/leaf/')) return placed(u, { claim_id: u.pathname.split('/').pop() });
  if (u.pathname.startsWith('/b/level/')) return placed(u, { kind: 'leaf', breadcrumbs: [], edges: [], nodes: [1, 2, 3, 4, 5].map((n) => ({ id: uid(n), kind: 'claim', label: 'Claim ' + n, x: 0, y: 0 })) });
  return undefined;
};
const mapsAsked = (page, p) => page.asked(p).map((u) => new URL(u, 'http://atlas.test').searchParams.get('map'));

test('with a map list a view link opens the view, and every read of it names the picked map', async () => {
  const time = await open('#tc-' + simple(3), { maps: MAPS, answer: onMap, count: 150 });
  assert.match(time.title(), /^Timeline · On team/);
  assert.deepEqual(selected(time), ['Claim 3']);
  await time.press('Show later claims');
  assert.deepEqual(mapsAsked(time, '/b/timeline'), [TEAM_KEY, TEAM_KEY], 'the later page stays on the map');
  const src = await open('#xc-' + simple(3), { maps: MAPS, answer: onMap });
  assert.match(src.title(), /^Sources · On team/);
  assert.match(src.text(), /The claim you followed is counted here/);
  assert.deepEqual(mapsAsked(src, '/b/sources'), [TEAM_KEY]);
  assert.equal(time.asked('/b/theme/').length + src.asked('/b/theme/').length, 0, 'the viewer’s own claim list is not read');
  const plain = await open('#tc-' + simple(3));
  assert.deepEqual(mapsAsked(plain, '/b/timeline'), [null], 'no map list, no map');
});

test('a claim drawn on the map offers its Timeline and Sources on that map', async () => {
  const page = await open('#c-' + simple(3), { maps: MAPS, answer: onMap });
  assert.equal(page.title(), 'Claim');
  await page.press('Show in Timeline');
  assert.deepEqual(selected(page), ['Claim 3']);
  assert.deepEqual(mapsAsked(page, '/b/timeline'), [TEAM_KEY]);
  await page.press('← On team');
  await page.press('Sources');
  assert.deepEqual(mapsAsked(page, '/b/sources'), [TEAM_KEY]);
});

test('picking another map closes the view, and the next one reads the new map', async () => {
  const held = hold('/b/timeline');
  const page = await open('#tc-' + simple(3), { maps: MAPS, answer: (u) => onMap(u) || held.answer(u) });
  await page.pick('public');
  assert.equal(page.title(), 'All regions');
  await held.release();
  assert.equal(page.title(), 'All regions', 'the closed view does not draw');
  assert.equal(page.dots().length, 0);
  await page.press('Region');
  await page.press('On public');
  await page.press('Timeline');
  assert.deepEqual(mapsAsked(page, '/b/timeline'), [TEAM_KEY, 'public']);
});

test('a view link that is looked up while the viewer picks another map opens nothing', async () => {
  const held = hold('/b/leaf/');
  const page = await open('#tc-' + simple(3), { maps: MAPS, answer: (u) => (held.answer(u) ? held.answer(u).then(() => onMap(u)) : onMap(u)) });
  await page.pick('public');
  await held.release();
  assert.equal(page.asked('/b/timeline').length, 0);
  assert.doesNotMatch(page.title(), /^Timeline/);
});

test('a view link to a claim the picked map does not draw says so and reads nothing', async () => {
  for (const key of ['tc', 'xc']) {
    const page = await open('#' + key + '-' + simple(49), { maps: MAPS });
    assert.equal(page.notice(), 'That claim is not on the map you picked.');
    assert.equal(page.asked('/b/timeline').length + page.asked('/b/sources').length, 0);
  }
});

test('links between pages are drawn when the answer has them, else the list says they are not', async () => {
  const later = { id: uid(800001), source_id: uid(120), target_id: uid(2), relationship: 'supports' };
  const answer = (across) => (u) => {
    if (u.pathname !== '/b/timeline') return undefined;
    const second = u.searchParams.get('after') === '100';
    const claims = Array.from({ length: second ? 50 : 100 }, (_, i) => i + (second ? 101 : 1));
    const body = { claims: claims.map((n) => ({ id: uid(n), label: 'Claim ' + n, truth_value: 0.5, created_at: filed(n) })), links: second && across ? [later] : [], links_truncated: false, next: second ? null : '100' };
    return across === undefined ? body : Object.assign(body, { links_across_pages: across });
  };
  const joined = await open('#tc-' + simple(2), { answer: answer(true) });
  assert.doesNotMatch(joined.text(), /not between pages/);
  await joined.press('Show later claims');
  assert.equal(joined.arcs().length, 1);
  assert.doesNotMatch(joined.text(), /not between pages/);
  for (const across of [false, undefined]) {
    const apart = await open('#tc-' + simple(2), { answer: answer(across) });
    assert.match(apart.text(), /Links are drawn within each page of claims, not between pages/);
  }
});

test('Sources names the people behind an agent’s claims', async () => {
  const agent = (more) => ({ sources: [{ kind: 'agent', id: AGENT, name: 'An agent', claim_count: 2, people: [{ id: uid(7), name: 'Ada', href: '/agent/' + uid(7) }, { id: uid(8), name: null, href: '//evil.example' }], people_truncated: more }], next: null });
  const page = await open('#xc-' + simple(1), { answer: (u) => (u.pathname === '/b/sources' ? agent(false) : undefined) });
  assert.match(page.text(), /Filed for Ada, Unnamed person(?! and)/);
  assert.deepEqual(page.links().filter((a) => a[0] === 'Ada' || a[0] === 'Unnamed person'), [['Ada', '/agent/' + uid(7)]]);
  const more = await open('#xc-' + simple(1), { answer: (u) => (u.pathname === '/b/sources' ? agent(true) : undefined) });
  assert.match(more.text(), /Unnamed person and perhaps others/);
  assert.doesNotMatch((await open('#xc-' + simple(1))).text(), /Filed for/);
});

test('Sources says when the people could not be looked up, and still lists the sources', async () => {
  const late = /Some of the people these agents filed for could not be looked up in time\./;
  const answer = (extra) => (u) => (u.pathname === '/b/sources' ? { sources: [{ kind: 'agent', id: AGENT, name: 'An agent', claim_count: 2 }], next: null, ...extra } : undefined);
  const page = await open('#xc-' + simple(1), { answer: answer({ people_unavailable: true }) });
  assert.match(page.text(), late);
  assert.match(page.text(), /An agent/);
  assert.doesNotMatch((await open('#xc-' + simple(1), { answer: answer({}) })).text(), late);
});
