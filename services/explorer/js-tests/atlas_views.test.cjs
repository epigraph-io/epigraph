// Tests for static/atlas_views.js, the Atlas Sources and Timeline view rules.
// Run from services/explorer:  node --test js-tests/atlas_views.test.cjs
// Plain node:test, no dependencies. Bodies are shaped like the
// /bff/atlas/sources and /bff/atlas/timeline answers (tests/atlas_views.rs).
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const V = require('../static/atlas_views.js');

const T = '2c9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a10';
const id = (n) => '0b9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a' + String(n).padStart(2, '0');
const claim = (n, at, label) => ({ id: id(n), key: 'c-' + id(n).replace(/-/g, ''), label: label || 'claim ' + n, truth_value: 0.5, created_at: at });
const link = (n, rel, a, b) => ({ id: '7a9a5a4e-5f43-4c4b-9a52-3f0d1e2c7a' + String(n).padStart(2, '0'), source_id: id(a), target_id: id(b), relationship: rel });

test('view URLs carry only checked parts, on a local base', () => {
  assert.equal(V.sourcesUrl('/explorer/bff/atlas/sources', T, null), '/explorer/bff/atlas/sources?theme_id=' + T);
  assert.equal(V.sourcesUrl('/explorer/bff/atlas/sources', null, null), '/explorer/bff/atlas/sources');
  assert.equal(
    V.timelineUrl('/explorer/bff/atlas/timeline', T, 'k1.1.ab'),
    '/explorer/bff/atlas/timeline?theme_id=' + T + '&after=k1.1.ab',
  );
  // A cursor is encoded, never spliced.
  assert.equal(V.timelineUrl('/b', T, 'a&b=c'), '/b?theme_id=' + T + '&after=a%26b%3Dc');
  // A timeline needs a theme; ids and bases are checked.
  assert.equal(V.timelineUrl('/b', null, null), null);
  assert.equal(V.timelineUrl('/b', 'nope', null), null);
  assert.equal(V.sourcesUrl('/b', 'nope', null), null);
  for (const base of [null, '', 'https://evil.example/x', '//evil.example/x', '/x?y=1', '/x#y', '/x y']) {
    assert.equal(V.sourcesUrl(base, T, null), null, String(base));
    assert.equal(V.timelineUrl(base, T, null), null, String(base));
  }
});

test('a view URL names the picked map, and a bad map key gives no URL at all', () => {
  const team = 'team-' + T.replace(/-/g, '');
  assert.equal(V.sourcesUrl('/b', T, 'x', 'public'), '/b?map=public&theme_id=' + T + '&after=x');
  assert.equal(V.timelineUrl('/b', T, null, null, team), '/b?map=' + team + '&theme_id=' + T);
  assert.equal(V.sourcesUrl('/b', null, null, 'public'), null, 'a map is read one theme at a time');
  for (const map of ['', 'team-', 'team-' + T, 'Public', 'x&y=1', 7, {}]) {
    assert.equal(V.sourcesUrl('/b', T, null, map), null, String(map));
    assert.equal(V.timelineUrl('/b', T, null, null, map), null, String(map));
  }
});

test('an agent lists the people it filed for, linked only to local paths', () => {
  const agent = (more) => V.sourceGroups([Object.assign({ kind: 'agent', id: id(4), name: 'Bot', claim_count: 1 }, more)])[0].items[0].filedFor;
  assert.equal(agent({}), null);
  assert.equal(agent({ people: [], people_truncated: false }), null);
  assert.deepEqual(
    agent({ people: [{ id: id(1), name: ' Ada ', href: '/agent/x' }, { id: id(2), name: '', href: '//evil.example' }, { id: 'nope', name: 'No' }, null], people_truncated: true }),
    { people: [{ label: 'Ada', href: '/agent/x' }, { label: 'Unnamed person', href: null }], more: true },
  );
});

test('sources group as papers, agents, web, in the API order, each once', () => {
  const groups = V.sourceGroups([
    { kind: 'web', domain: 'example.org', claim_count: 2 },
    {
      kind: 'paper', id: id(1), doi: '10.1/x', doi_href: 'https://doi.org/10.1/x', title: 'A paper',
      authors: [{ id: id(2), name: 'Ada', pending_countersign: false }, { id: id(3), name: 'Bo', pending_countersign: true }],
      authors_truncated: true, claim_count: 12,
    },
    { kind: 'agent', id: id(4), name: null, href: '/explorer/agent/' + id(4), claim_count: 4 },
    { kind: 'paper', id: id(5), doi: '10.1/y', doi_href: 'javascript:alert(1)', title: null, authors: [], authors_truncated: false, claim_count: 3 },
    { kind: 'paper', id: id(1), title: 'again', claim_count: 1 },
    { kind: 'agent', id: id(6), name: 'Evil', href: '//evil.example/agent', claim_count: 1 },
    { kind: 'dataset', id: id(7), claim_count: 9 },
    { kind: 'paper', id: 'nope', claim_count: 1 },
    { kind: 'web', domain: '  ', claim_count: 1 },
  ]);
  assert.deepEqual(groups.map((g) => g.kind), ['paper', 'agent', 'web']);
  const [papers, agents, web] = groups;
  assert.deepEqual(papers.items.map((i) => i.label), ['A paper', '10.1/y']);
  assert.equal(papers.items[0].detail, 'Ada, Bo (unconfirmed) and others');
  assert.equal(papers.items[0].href, 'https://doi.org/10.1/x');
  assert.equal(papers.items[0].count, 12);
  assert.equal(papers.items[1].href, null, 'only a doi.org link goes out');
  assert.equal(papers.items[1].detail, null);
  assert.equal(agents.items[0].label, 'Unnamed agent');
  assert.equal(agents.items[0].href, '/explorer/agent/' + id(4));
  assert.equal(agents.items[1].href, null, 'an agent links only to a local path');
  assert.deepEqual(web.items.map((i) => i.label), ['example.org']);
  assert.deepEqual(V.sourceGroups([]), []);
  assert.deepEqual(V.sourceGroups(null), []);
  assert.equal(V.countWords(1), '1 claim');
  assert.equal(V.countWords(-3), '0 claims');
});

test('timeline ticks follow the span: days, weeks, months, quarters, years', () => {
  const at = (s) => Date.parse(s);
  assert.equal(V.granule(3 * 86400000, 6), 'day');
  assert.equal(V.granule(30 * 86400000, 6), 'week');
  assert.equal(V.granule(150 * 86400000, 6), 'month');
  assert.equal(V.granule(500 * 86400000, 6), 'quarter');
  assert.equal(V.granule(5 * 365 * 86400000, 6), 'year');
  const y = V.ticks(at('2021-06-01T00:00:00Z'), at('2025-02-01T00:00:00Z'), 6);
  assert.equal(y.granule, 'year');
  assert.deepEqual(y.ticks.map((t) => t.label), ['2022', '2023', '2024', '2025']);
  const q = V.ticks(at('2025-02-10T00:00:00Z'), at('2026-01-05T00:00:00Z'), 6);
  assert.equal(q.granule, 'quarter');
  assert.deepEqual(q.ticks.map((t) => t.label), ['Q2 2025', 'Q3 2025', 'Q4 2025', 'Q1 2026']);
  const m = V.ticks(at('2026-01-15T00:00:00Z'), at('2026-04-02T00:00:00Z'), 6);
  assert.deepEqual(m.ticks.map((t) => t.label), ['Feb 2026', 'Mar 2026', 'Apr 2026']);
  // Weeks start on Monday, in UTC (2026-03-02 is a Monday).
  const w = V.ticks(at('2026-03-01T12:00:00Z'), at('2026-03-20T00:00:00Z'), 6);
  assert.equal(w.granule, 'week');
  assert.deepEqual(w.ticks.map((t) => t.label), ['2 Mar', '9 Mar', '16 Mar']);
  const d = V.ticks(at('2026-03-01T12:00:00Z'), at('2026-03-04T00:00:00Z'), 6);
  assert.deepEqual(d.ticks.map((t) => t.label), ['2 Mar', '3 Mar', '4 Mar']);
  for (const r of [y, q, m, w, d]) {
    for (let i = 1; i < r.ticks.length; i++) assert.ok(r.ticks[i].t > r.ticks[i - 1].t);
  }
  assert.deepEqual(V.ticks(5, 1, 6).ticks, []);
});

test('timeline dots sit on a linear time scale, oldest first', () => {
  const lay = V.timelineLayout(
    [
      claim(3, '2026-03-01T00:00:00Z'),
      claim(1, '2026-01-01T00:00:00Z'),
      claim(2, '2026-02-01T00:00:00Z'),
      claim(4, 'not a time'),
      { id: 'nope', created_at: '2026-01-01T00:00:00Z' },
      claim(1, '2026-05-01T00:00:00Z'),
    ],
    [],
    { width: 600, pad: 0 },
  );
  assert.deepEqual(lay.dots.map((d) => d.id), [id(1), id(2), id(3)]);
  assert.equal(lay.dots[0].x, 0);
  assert.equal(lay.dots[2].x, 600);
  // x is proportional to time: Jan→Feb is 31 days of 59.
  assert.ok(Math.abs(lay.dots[1].x - (31 / 59) * 600) < 1e-9);
  // Ticks share the dots' scale.
  for (const t of lay.ticks) assert.ok(Math.abs(t.x - ((t.t - lay.min) / (lay.max - lay.min)) * 600) < 1e-9);
  assert.deepEqual(lay.ticks.map((t) => t.label), ['Jan 2026', 'Feb 2026', 'Mar 2026']);
  // One claim (or one instant) sits in the middle.
  const one = V.timelineLayout([claim(1, '2026-01-01T00:00:00Z')], [], { width: 600 });
  assert.equal(one.dots[0].x, 300);
});

test('timeline arcs run from the earlier claim to the later, toned by relationship', () => {
  const claims = [claim(1, '2026-01-01T00:00:00Z'), claim(2, '2026-02-01T00:00:00Z'), claim(3, '2026-03-01T00:00:00Z')];
  const lay = V.timelineLayout(
    claims,
    [
      link(1, 'supports', 3, 1), // points back in time: drawn 1 → 3
      link(2, 'contradicts', 1, 2),
      link(3, 'cites', 2, 3),
      link(4, 'supports', 2, 99), // an end off the lane
      link(5, 'supports', 2, 2), // a loop
      link(1, 'supports', 3, 1), // the same link twice
    ],
    { width: 600, pad: 0 },
  );
  assert.deepEqual(
    lay.arcs.map((a) => [a.from, a.to, a.tone]),
    [
      [id(1), id(3), 'support'],
      [id(1), id(2), 'oppose'],
      [id(2), id(3), 'neutral'],
    ],
  );
  for (const a of lay.arcs) {
    assert.ok(a.x1 <= a.x2, 'earlier on the left');
    assert.ok(a.rise > 0 && a.rise <= 60);
  }
  assert.equal(V.arcTone('REFUTES'), 'oppose');
  assert.equal(V.arcTone('corroborates'), 'support');
  assert.equal(V.arcTone(undefined), 'neutral');
});

test('later pages append each claim and link once', () => {
  const a = { claims: [claim(1, '2026-01-01T00:00:00Z'), claim(2, '2026-02-01T00:00:00Z')], links: [link(1, 'supports', 1, 2)] };
  const b = { claims: [claim(2, '2026-02-01T00:00:00Z'), claim(3, '2026-03-01T00:00:00Z')], links: [link(1, 'supports', 1, 2), link(2, 'cites', 2, 3)] };
  const m = V.mergePages(a, b);
  assert.deepEqual(m.claims.map((c) => c.id), [id(1), id(2), id(3)]);
  assert.deepEqual(m.links.map((l) => l.relationship), ['supports', 'cites']);
  assert.deepEqual(V.mergePages(null, a).claims.length, 2);
  assert.equal(V.dayLabel('2026-03-12T23:00:00Z'), '12 Mar 2026');
  assert.equal(V.dayLabel('soon'), '');
});

// ---- zoom, lanes per source and deep links ---------------------------------

const DAY = 86400000;
const at = (v) => Date.parse(v);

test('zoom and pan stay inside the claims range and stop at two days', () => {
  const full = { min: 0, max: 100 * DAY };
  const half = V.zoomRange(full, full, 2);
  assert.deepEqual(half, { min: 25 * DAY, max: 75 * DAY });
  assert.deepEqual(V.zoomRange(half, full, 0.5), full, 'out again');
  assert.deepEqual(V.zoomRange(half, full, 0.1), full, 'never wider than the claims');
  let v = full;
  for (let i = 0; i < 20; i++) v = V.zoomRange(v, full, 2);
  assert.equal(v.max - v.min, 2 * DAY);
  assert.deepEqual(V.panRange(half, full, 0.5), { min: 50 * DAY, max: 100 * DAY });
  assert.deepEqual(V.panRange(half, full, 9), { min: 50 * DAY, max: 100 * DAY }, 'stops at the end, same span');
  assert.deepEqual(V.panRange(half, full, -9), { min: 0, max: 50 * DAY });
  const short = { min: 5, max: 5 + DAY };
  assert.deepEqual(V.zoomRange(short, short, 2), short, 'a range under two days does not zoom');
});

test('a zoomed layout rescales, regranulates, and keeps arcs that leave the view', () => {
  const claims = [claim(1, '2026-01-01T00:00:00Z'), claim(2, '2026-02-01T00:00:00Z'), claim(3, '2026-02-05T00:00:00Z'), claim(4, '2026-06-01T00:00:00Z')];
  const links = [link(1, 'supports', 2, 3), link(2, 'refutes', 3, 4), link(3, 'cites', 1, 4)];
  const range = { min: at('2026-02-01T00:00:00Z'), max: at('2026-02-05T00:00:00Z') };
  const lay = V.timelineLayout(claims, links, { width: 600, pad: 0, range });
  assert.deepEqual(lay.dots.map((d) => [d.id, d.x]), [[id(2), 0], [id(3), 600]]);
  assert.equal(lay.granule, 'day');
  assert.deepEqual(lay.ticks.map((t) => t.label), ['1 Feb', '2 Feb', '3 Feb', '4 Feb', '5 Feb']);
  assert.deepEqual(lay.arcs.map((a) => [a.from, a.to]), [[id(2), id(3)], [id(3), id(4)]], 'an arc with both ends outside is not drawn');
  assert.ok(lay.arcs[1].x2 > 600, 'the far end lies off the drawing');
  assert.equal(V.timelineLayout(claims, links, { width: 600 }).granule, 'month', 'unzoomed');
});

test('framing a claim shows every claim it links to, either way', () => {
  const claims = [claim(1, '2026-01-01T00:00:00Z'), claim(2, '2026-03-01T00:00:00Z'), claim(3, '2026-03-11T00:00:00Z'), claim(4, '2026-03-21T00:00:00Z'), claim(5, '2026-12-01T00:00:00Z')];
  const links = [link(1, 'supports', 3, 2), link(2, 'refutes', 4, 3), link(3, 'cites', 1, 5), link(4, 'cites', 3, 99)];
  const r = V.frameRange(claims, links, id(3));
  assert.deepEqual(r, { min: at('2026-02-27T00:00:00Z'), max: at('2026-03-23T00:00:00Z') });
  const first = V.frameRange(claims, links, id(1));
  assert.equal(first.min, at('2026-01-01T00:00:00Z'), 'held inside the claims range');
  assert.equal(V.frameRange(claims, [], id(3)), null, 'a claim with no link keeps the range it is seen in');
  assert.equal(V.frameRange(claims, [link(1, 'cites', 3, 99)], id(3)), null, 'nor does a link to a claim not loaded count');
  assert.equal(V.frameRange(claims, links, id(9)), null);
});

const src = (kind, n, name, more) => Object.assign({ key: kind + ':' + id(n), kind, id: id(n), name, doi: null, doi_href: null, href: null }, more);

test('lanes per source: most claims first, unknown sources apart, arcs across lanes', () => {
  const claims = [claim(1, '2026-01-01T00:00:00Z'), claim(2, '2026-02-01T00:00:00Z'), claim(3, '2026-03-01T00:00:00Z'), claim(4, '2026-04-01T00:00:00Z')];
  assert.deepEqual(V.laneIdsToAsk(claims, null), [id(1), id(2), id(3), id(4)]);
  let state = V.mergeLaneSources(
    null,
    {
      claims: [{ id: id(1), source: 'person:' + id(20) }, { id: id(2), source: 'paper:' + id(21) }, { id: id(4), source: 'paper:' + id(99) }],
      sources: [
        src('person', 20, 'Hal', { href: '//evil.example/x' }),
        src('paper', 21, null, { doi: '10.1/x', doi_href: 'javascript:alert(1)' }),
        Object.assign(src('agent', 22, 'x'), { key: 'agent:other' }),
      ],
    },
    [id(1), id(2), id(4)],
  );
  assert.deepEqual(V.laneIdsToAsk(claims, state), [id(3)], 'a claim is not asked for twice');
  const unsafe = V.sourceLanes(claims, state).lanes.map((l) => [l.key, l.href]);
  assert.deepEqual(unsafe, [['person:' + id(20), null], ['paper:' + id(21), null], ['unknown', null]], 'no link but a DOI or a local path');
  state = V.mergeLaneSources(state, { claims: [{ id: id(3), source: 'paper:' + id(21) }], sources: [src('paper', 21, null, { doi: '10.1/x' })] }, [id(3)]);
  const { lanes, laneOf } = V.sourceLanes(claims, state);
  assert.deepEqual(lanes.map((l) => [l.label, l.count, l.href]), [['10.1/x', 2, null], ['Hal', 1, null], ['Source not known', 1, null]]);
  const odd = { claims: [{ id: id(1), source: 'agent:other' }], sources: [Object.assign(src('agent', 22, 'x'), { key: 'agent:other' })] };
  assert.deepEqual(V.sourceLanes(claims, V.mergeLaneSources(null, odd, [])).lanes.map((l) => l.key), ['unknown'], 'a source whose key is not its own id is not used');
  const lay = V.timelineLayout(claims, [link(1, 'supports', 1, 2)], { width: 600, laneOf });
  assert.deepEqual(lay.dots.map((d) => d.lane), [1, 0, 0, 2]);
  assert.deepEqual([lay.arcs[0].lane1, lay.arcs[0].lane2], [1, 0]);
  assert.deepEqual(V.sourceLanes(claims, null).lanes.map((l) => [l.key, l.count]), [['unknown', 4]], 'nothing is guessed before the answer');
});

test('an answer that stopped early leaves the claims it did not name to ask', () => {
  const claims = [1, 2, 3].map((n) => claim(n, '2026-01-0' + n + 'T00:00:00Z'));
  const body = { claims: [{ id: id(1), source: 'agent:' + id(20) }], sources: [src('agent', 20, 'A')], unavailable: [id(2), id(3)] };
  const asked = [id(1), id(2), id(3)];
  assert.deepEqual(V.laneIdsToAsk(claims, V.mergeLaneSources(null, Object.assign({ stopped: true }, body), asked)), [id(3), id(2)], 'the one asked first goes last');
  assert.deepEqual(V.laneIdsToAsk(claims, V.mergeLaneSources(null, Object.assign({ stopped: false }, body), asked)), []);
});

test('claims already sent are asked again last, the longest ago first', () => {
  const claims = [1, 2, 3, 4, 5].map((n) => claim(n, '2026-01-0' + n + 'T00:00:00Z'));
  const stopped = { claims: [], sources: [], stopped: true };
  let state = V.mergeLaneSources(null, stopped, [id(1), id(2)]);
  assert.deepEqual(V.laneIdsToAsk(claims, state), [id(3), id(4), id(5), id(2), id(1)]);
  state = V.mergeLaneSources(state, stopped, [id(3), id(4)]);
  assert.deepEqual(V.laneIdsToAsk(claims, state), [id(5), id(2), id(1), id(4), id(3)]);
  state = V.mergeLaneSources(state, { claims: [{ id: id(2), source: 'agent:' + id(20) }], sources: [src('agent', 20, 'A')], stopped: true }, [id(2), id(1)]);
  assert.deepEqual(V.laneIdsToAsk(claims, state), [id(5), id(4), id(3), id(1)]);
});

test('lanes past the cap share one lane, and no claim is dropped', () => {
  assert.equal(V.MAX_LANES, 12, 'the README says twelve');
  const n = V.MAX_LANES + 3;
  const claims = [];
  const body = { claims: [], sources: [] };
  for (let i = 1; i <= n; i++) {
    claims.push(claim(i, '2026-01-' + String(i).padStart(2, '0') + 'T00:00:00Z'));
    body.sources.push(src('agent', 40 + i, 'agent ' + i, { href: '/explorer/agent/' + id(40 + i) }));
    body.claims.push({ id: id(i), source: 'agent:' + id(40 + i) });
  }
  const { lanes, laneOf } = V.sourceLanes(claims, V.mergeLaneSources(null, body, []));
  assert.equal(lanes.length, V.MAX_LANES);
  assert.equal(lanes[0].href, '/explorer/agent/' + id(41));
  assert.deepEqual([lanes[lanes.length - 1].label, lanes[lanes.length - 1].count], ['Other sources (4)', 4]);
  assert.equal(laneOf.size, n);
  assert.equal(lanes.reduce((a, l) => a + l.count, 0), n);
});

test('view deep links hold one full claim id and nothing else', () => {
  const simple = id(1).replace(/-/g, '');
  assert.equal(V.viewHash('timeline', id(1)), '#tc-' + simple);
  assert.equal(V.viewHash('sources', id(1)), '#xc-' + simple);
  assert.equal(V.viewHash('map', id(1)), null);
  assert.equal(V.viewHash('timeline', 'nope'), null);
  assert.deepEqual(V.parseViewHash('#tc-' + simple), { view: 'timeline', key: 'c-' + simple });
  assert.deepEqual(V.parseViewHash('#xc-' + id(1)), { view: 'sources', key: 'c-' + id(1) });
  for (const bad of ['#c-' + simple, '#t-' + simple, '#tc-' + simple.slice(0, 8), '#tc-' + simple.toUpperCase(), '#tc-' + simple + '0', 'tc-' + simple, '', null]) {
    assert.equal(V.parseViewHash(bad), null, String(bad));
  }
});

test('timeline and lane requests carry only checked parts', () => {
  assert.equal(V.timelineUrl('/b', T, null, '2026-01-01T00:00:00.000Z'), '/b?theme_id=' + T + '&from=2026-01-01T00%3A00%3A00.000Z');
  assert.equal(V.laneSourcesUrl('/b', [id(1), id(2)]), '/b?ids=' + id(1) + '%2C' + id(2));
  assert.equal(V.LANE_IDS, 25, 'LANE_IDS_CAP in src/bff/atlas_lanes.rs: a longer list is a 400');
  assert.equal(V.laneSourcesUrl('/b', []), null);
  assert.equal(V.laneSourcesUrl('/b', [id(1), 'nope']), null);
  assert.equal(V.laneSourcesUrl('/b', Array.from({ length: V.LANE_IDS + 1 }, (_, i) => id(i))), null);
  assert.equal(V.laneSourcesUrl('//evil.example', [id(1)]), null);
});

test('a claim is found in Sources under the entry that counts it', () => {
  assert.equal(V.overviewSourceKey({ source: 'literature', paper: { id: id(1) } }), 'paper:' + id(1));
  const agent = { source: 'agent', filed_by: { agent: { id: id(2) }, human: { id: id(3) } }, corroborated_by: [] };
  assert.equal(V.overviewSourceKey(agent), 'agent:' + id(2), 'the overview lists agents, not people');
  assert.equal(V.overviewSourceKey(Object.assign({}, agent, { corroborated_by: [{ id: id(4) }] })), 'paper:' + id(4));
  for (const bad of [null, {}, { source: 'dataset' }, { source: 'literature', paper: { id: 'x' } }]) assert.equal(V.overviewSourceKey(bad), null);
});

// ---- provenance (the claim panel's section from /bff/atlas/claim) ---------

const person = (n, name) => ({ id: id(n), name, href: '/explorer/agent/' + id(n) });
const flat = (row) => row.parts.map((p) => p.text).join('');
const rowOf = (rows, title) => rows.find((r) => r.title === title);

const literature = () => ({
  source: 'literature',
  filed_at: '2026-11-01T10:00:00Z',
  ingested_at: '2026-10-31T09:00:00Z',
  paper: {
    id: id(1), doi: '10.1/x', doi_href: 'https://doi.org/10.1/x', title: 'A paper',
    authors: [person(2, 'Ada'), Object.assign(person(3, 'Bo'), { role: 'editor' })],
    pending_authors: [person(4, 'Pending Pat')],
    added_authors: [person(5, 'Added Al')],
    authors_truncated: true,
  },
  ingested_by: { agent: person(6, 'ingest-bot'), human: person(7, 'Hal'), model: 'model-x', prompt_snapshot_id: id(8) },
  corroborated_by: [
    { id: id(9), doi: 'urn:epigraph:doc:k', doi_href: null, title: null },
    { id: id(10), doi: '10.2/y', doi_href: 'https://doi.org/10.2/y', title: 'Other' },
  ],
  corroborated_by_truncated: false,
});

test('provenance: a document-made claim lists its authors apart from pending and added ones', () => {
  const rows = V.provenanceRows(literature());
  assert.deepEqual(rows.map((r) => r.title), [
    'Source', 'Authors', 'Named, awaiting confirmation', 'Added by a later ingest', 'Not all names shown', 'Ingested', 'Filed',
    'Also recorded in',
  ]);
  assert.equal(flat(rowOf(rows, 'Authors')), 'Ada, Bo (editor)');
  assert.ok(!flat(rowOf(rows, 'Authors')).includes('Pending'), 'a pending author is never an author');
  assert.ok(!flat(rowOf(rows, 'Authors')).includes('Added'), 'an added author is never an author');
  assert.equal(flat(rowOf(rows, 'Named, awaiting confirmation')), 'Pending Pat');
  assert.equal(flat(rowOf(rows, 'Ingested')), 'by Hal via ingest-bot, using model-x, prompt snapshot 0b9a5a4e on 31 Oct 2026');
  assert.equal(flat(rowOf(rows, 'Filed')), '1 Nov 2026');
  const src = rowOf(rows, 'Source').parts[0];
  assert.deepEqual(src, { text: 'A paper', href: 'https://doi.org/10.1/x', external: true });
  const also = rowOf(rows, 'Also recorded in').parts;
  assert.deepEqual(also[0], { text: 'urn:epigraph:doc:k', href: null, external: false }, 'a non-DOI key is text only');
  assert.equal(also[2].href, 'https://doi.org/10.2/y');
  for (const p of rowOf(rows, 'Authors').parts.filter((x) => x.href)) {
    assert.ok(p.href.startsWith('/explorer/agent/') && !p.external, p.href);
  }
});

test('provenance: a cut author list never suggests more primary authors', () => {
  // The kernel's flag covers primary, pending and added names together: a
  // paper with three primary authors and many pending ones sets it too.
  const body = literature();
  body.paper.authors = [person(2, 'Ada'), person(3, 'Bo'), person(11, 'Cy')];
  body.paper.added_authors = [];
  const rows = V.provenanceRows(body);
  assert.equal(flat(rowOf(rows, 'Authors')), 'Ada, Bo, Cy');
  for (const r of rows) assert.ok(!flat(r).includes('and others'), r.title);
  assert.equal(flat(rowOf(rows, 'Not all names shown')), 'Some names on this document are not listed here.');
  assert.ok(rows.findIndex((r) => r.title === 'Not all names shown') > rows.findIndex((r) => r.title === 'Named, awaiting confirmation'));
  body.paper.authors_truncated = false;
  assert.equal(rowOf(V.provenanceRows(body), 'Not all names shown'), undefined, 'an uncut list has no note');
});

test('provenance: an agent claim names human, agent, then what the viewer may see', () => {
  const rows = V.provenanceRows({
    source: 'agent',
    filed_at: '2026-11-01T10:00:00Z',
    filed_by: { agent: person(6, 'bot'), human: null, model: null, prompt_snapshot_id: null },
    corroborated_by: [],
    corroborated_by_truncated: false,
  });
  assert.deepEqual(rows.map((r) => r.title), ['Filed by', 'Filed']);
  assert.equal(flat(rows[0]), 'bot', 'no human, model or snapshot is invented');
  const withAll = V.provenanceRows({
    source: 'agent',
    filed_by: { agent: person(6, null), human: person(7, 'Hal'), model: 'm', prompt_snapshot_id: id(8) },
  });
  assert.equal(flat(withAll[0]), 'Hal via Unnamed agent, using m, prompt snapshot 0b9a5a4e');
});

test('provenance: unsafe links and unknown bodies are refused', () => {
  const body = literature();
  body.paper.doi_href = 'javascript:alert(1)';
  body.ingested_by.agent.href = 'https://evil.example/agent';
  body.ingested_by.human.href = '//evil.example/x';
  body.corroborated_by[1].doi_href = 'https://evil.example/10.2/y';
  const rows = V.provenanceRows(body);
  assert.equal(rowOf(rows, 'Source').parts[0].href, null);
  for (const p of rowOf(rows, 'Ingested').parts) assert.equal(p.href, null, p.text);
  for (const p of rowOf(rows, 'Also recorded in').parts) assert.equal(p.href, null, p.text);
  for (const bad of [null, 'x', {}, { source: 'dataset' }, { source: 'literature', paper: { id: 'nope' } }]) {
    assert.equal(V.provenanceRows(bad), null, JSON.stringify(bad));
  }
  // An empty corroborating list and no date leave their rows out.
  const bare = V.provenanceRows({ source: 'agent', filed_by: { agent: person(6, 'bot') } });
  assert.deepEqual(bare.map((r) => r.title), ['Filed by']);
});
