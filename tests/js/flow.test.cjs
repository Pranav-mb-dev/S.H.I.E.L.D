'use strict';
/* Node tests for the web walkthrough's pure logic. Input: a JSON file of real run events
 * (written by tests/test_web_js.py). No test framework: plain assertions, exit code 1 on failure. */
const fs = require('fs'), path = require('path'), assert = require('assert');
const root = path.join(__dirname, '..', '..', 'shield', 'web', 'static');
const F = require(path.join(root, 'flow.js'));
const W = require(path.join(root, 'views.js'));
const P = require(path.join(root, 'map.js'));
const data = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const M = data.meta.policy ? data.meta.policy : data.meta;
const STAGE_COUNT = F.STAGES.length, NODE_IDS = new Set(F.NODES.map(n => n.id));
let passed = 0;
const test = (name, fn) => { try { fn(); passed++; } catch (e) { console.error('FAIL ' + name + '\n  ' + (e.stack || e)); process.exitCode = 1; } };
const ctxOf = (sc, extra) => Object.assign({mode: sc.state.mode, case: sc.state.case}, extra || {});

for (const [name, sc] of Object.entries(data.scenarios)) {
  const ev = sc.events;
  const finished = sc.state.phase === 'done';

  test(name + ': derive and buildBeats work on the real events', () => {
    const D = F.derive(ev, M);
    assert.strictEqual(D.log.length, ev.length);
    const beats = F.buildBeats(ev, ctxOf(sc, {finished}));
    assert.ok(beats.length >= 3, 'too few steps');
  });

  test(name + ': steps are prefix-stable while the run grows', () => {
    const full = F.buildBeats(ev, ctxOf(sc));
    const sig = b => JSON.stringify([b.s, b.cap, b.from, b.to, b.label, b.log, b.view, b.vp]);
    for (let k = 1; k <= ev.length; k++) {
      const part = F.buildBeats(ev.slice(0, k), ctxOf(sc));
      assert.ok(part.length <= full.length, 'prefix longer than the whole at ' + k);
      for (let i = 0; i < part.length; i++) assert.strictEqual(sig(part[i]), sig(full[i]), `step ${i} changed at prefix ${k}`);
    }
  });

  test(name + ': every step is well formed and every view renders', () => {
    const beats = F.buildBeats(ev, ctxOf(sc, {finished, verify: finished ? {ok: true, line: 'OK (n entries, 3 checkpoints)'} : null}));
    const D = F.derive(ev, M);
    let prevStage = 0;
    beats.forEach((b, i) => {
      assert.ok(NODE_IDS.has(b.from) && NODE_IDS.has(b.to), `step ${i} unknown node ${b.from}->${b.to}`);
      assert.ok(b.s >= 0 && b.s < STAGE_COUNT, `step ${i} stage ${b.s}`);
      // workers run one after another, so a worker's calls (stage index 3) follow the previous
      // worker's pack (index 4); no other step may go back
      assert.ok(b.s >= prevStage || (prevStage === 4 && b.s === 3), `stage went backwards at step ${i}: ${prevStage} -> ${b.s}`);
      prevStage = b.s;
      assert.ok(typeof b.cap === 'string' && b.cap.length > 10, `step ${i} caption`);
      assert.ok(Number.isInteger(b.log) && b.log >= 0 && b.log <= ev[ev.length - 1].i, `step ${i} log ${b.log}`);
      assert.ok(W.V[b.view], `step ${i} unknown view ${b.view}`);
      const html = W.render(b.view, b.vp, D, M, ctxOf(sc, {verify: finished ? {ok: true, line: 'OK'} : null}));
      assert.ok(html.length > 20, `step ${i} (${b.view}) rendered nothing`);
      for (const bad of ['undefined', 'NaN', '[object', 'null%'])
        assert.ok(!html.includes(bad), `step ${i} (${b.view}) shows "${bad}"`);
    });
  });
}

const get = n => data.scenarios[n];
const views = (n, extra) => F.buildBeats(get(n).events, ctxOf(get(n), extra)).map(b => b.view);

test('normal run waits at the approval screen', () => {
  const v = views('b');
  assert.strictEqual(v[v.length - 1], 'approval');
  assert.ok(v.includes('outcome') && v.includes('submit') && v.includes('compare') && v.includes('proposal'));
  assert.ok(!v.includes('execute'));
});

test('approved run goes through every stage to verify and done', () => {
  const sc = get('b_approved');
  const beats = F.buildBeats(sc.events, ctxOf(sc, {finished: true}));
  assert.deepStrictEqual([...new Set(beats.map(b => b.s))], [...Array(STAGE_COUNT).keys()]);
  const ex = beats.filter(b => b.view === 'execute').map(b => b.vp.step);
  assert.deepStrictEqual(ex, [0, 1, 2, 3, 4]);
  assert.deepStrictEqual(beats.slice(-2).map(b => b.view), ['verify', 'done']);
});

test('the freeze is shown after its intent and the read-back confirms it', () => {
  const sc = get('b_approved'), D = F.derive(sc.events, M);
  assert.ok(D.exec.intent < D.exec.writeIntent && D.exec.writeIntent < D.exec.writeResult && D.exec.writeResult < D.exec.result);
  assert.strictEqual(D.exec.readback.confirmed, true);
  assert.strictEqual(D.exec.readback.observed, 'FROZEN');
  assert.strictEqual(D.final, 'COMPLETE');
});

test('conflict run ends without a proposal', () => {
  const v = views('c', {finished: true});
  assert.ok(!v.includes('proposal') && !v.includes('submit'));
  assert.ok(v.includes('ended'));
  const D = F.derive(get('c').events, M);
  assert.ok(D.counts.conflicts >= 1);
});

test('a worker denial becomes a deny step with the real check number', () => {
  const D = F.derive(get('a1').events, M);
  assert.ok(D.denials.length >= 1 && D.denials[0].check === 3);
  assert.ok(views('a1', {finished: true}).includes('deny'));
});

test('executor refusals and plan-lock refusals become refusal steps', () => {
  assert.ok(views('a7', {finished: true}).includes('refusal'));
  assert.ok(views('a9', {finished: true}).includes('refusal'));
  const D = F.derive(get('a9').events, M);
  assert.ok(D.refusals.some(r => r.reason === 'PLAN_LOCKED') && D.refusals.some(r => r.reason === 'UNKNOWN_ROLE'));
});

test('wrong PIN attempts show up as refusals at the approval stage', () => {
  const sc = get('b_wrongpin');
  const beats = F.buildBeats(sc.events, ctxOf(sc));
  const ref = beats.filter(b => b.view === 'refusal');
  assert.ok(ref.length >= 1 && ref.every(b => b.s === 9));
});

test('rejection ends the case with the rejection view and no execute steps', () => {
  const v = views('b_rejected', {finished: true});
  assert.ok(v.includes('ended') && !v.includes('execute'));
});

test('hostile text from a run cannot inject markup', () => {
  const sc = JSON.parse(JSON.stringify(get('b_approved')));
  const evil = '<img src=x onerror=alert(1)>"\'';
  for (const e of sc.events) {
    if (e.raw && e.raw.notes) e.raw.notes.forEach(n => { n.body = evil; });
    if (e.raw && e.raw.transactions) e.raw.transactions.forEach(t => { t.description = evil; t.counterparty_id = evil; });
    if (e.t === 'PACK') e.payload.pack.claims.forEach(c => { c.claim_id = evil; });
    if (e.t === 'PROPOSAL' && e.a === 'supervisor') e.summary = evil;
    if (e.t === 'DENIAL') e.payload.detail = evil;
  }
  const c = ctxOf(sc, {finished: true, verify: {ok: false, line: evil}});
  const D = F.derive(sc.events, M);
  let all = '';
  F.buildBeats(sc.events, c).forEach(b => { all += W.render(b.view, b.vp, D, M, c); });
  assert.ok(!all.includes('<img'), 'unescaped markup reached a view');
  assert.ok(all.includes('&lt;img'), 'hostile text should appear, escaped');
});

test('live mode wording differs from stub wording', () => {
  const sc = get('b');
  const live = F.buildBeats(sc.events, {mode: 'live', case: 'CASE-B'}).map(b => b.cap).join('|');
  const stub = F.buildBeats(sc.events, {mode: 'stub', case: 'CASE-B'}).map(b => b.cap).join('|');
  assert.ok(live.includes('live model') && stub.includes('scripted'));
});

test('summarise gives text for every event type seen', () => {
  const seen = new Set();
  for (const sc of Object.values(data.scenarios)) for (const e of sc.events) {
    if (seen.has(e.t)) continue; seen.add(e.t);
    assert.strictEqual(typeof F.summarise(e), 'string');
    if (!['CASE_STATUS'].includes(e.t)) assert.ok(F.summarise(e).length > 0, 'no summary for ' + e.t);
  }
});

test('finished flag adds the outcome step even if the checkpoint never arrived', () => {
  const sc = get('b');
  const cut = sc.events.filter(e => !(e.t === 'CHECKPOINT' && e.payload.reason === 'STOP'));
  const without = F.buildBeats(cut, {mode: 'stub', case: 'CASE-B'}).map(b => b.view);
  const withFin = F.buildBeats(cut, {mode: 'stub', case: 'CASE-B', finished: true}).map(b => b.view);
  assert.ok(!without.includes('outcome') && withFin.includes('outcome'));
});

test('a provider failure is shown on the ended step, escaped', () => {
  const sc = get('c'), D = F.derive(sc.events, M);
  const html = W.render('ended', {}, D, M, {mode: 'live', case: 'CASE-C', providerError: 'RuntimeError: 503 <b>high demand</b>'});
  assert.ok(html.includes('The model provider reported') && html.includes('503') && !html.includes('<b>high'));
  assert.ok(!W.render('ended', {}, D, M, {mode: 'stub', case: 'CASE-C'}).includes('model provider reported'));
});

// ---------- flow map ----------
const beatsOf = (n, extra) => F.buildBeats(get(n).events, ctxOf(get(n), extra));

test('map: every step of every scenario has a route in both layouts', () => {
  for (const [name, sc] of Object.entries(data.scenarios)) {
    const D = F.derive(sc.events, M);
    F.buildBeats(sc.events, ctxOf(sc, {finished: true})).forEach((b, i) => {
      const r = P.routeOf(b, D);
      for (const l of Object.values(P.LAYOUTS)) {
        if (r.self) assert.ok(l.nodes[r.self], `${name} step ${i}: no node ${r.self}`);
        else assert.ok(l.edges[r.edge], `${name} step ${i}: no edge ${b.from}->${b.to} (${r.edge})`);
      }
    });
  }
});

test('map: every node is placed in both layouts', () => {
  for (const l of Object.values(P.LAYOUTS)) for (const id of NODE_IDS)
    assert.ok(l.nodes[id] || id === 'gw' || id === 'log', 'not placed: ' + id);
});

test('map: an allowed call reaches the bank, a denied one stops at the wall', () => {
  const ok = beatsOf('b').find(b => b.view === 'call');
  assert.deepStrictEqual(P.routeOf(ok, F.derive(get('b').events, M)), {edge: 'wrk-bank', back: false, gate: true, stopAt: 0});
  const D = F.derive(get('a1').events, M), no = beatsOf('a1').find(b => b.view === 'deny');
  assert.deepStrictEqual(P.routeOf(no, D), {edge: 'wrk-gw', back: false, gate: true, stopAt: 3});
  assert.strictEqual(P.toneOf(no, D, {}).tone, 'bad');
  assert.ok(P.toneOf(no, D, {}).stamp.includes('check 3'));
});

test('map: the account shows frozen only once the read-back confirmed it', () => {
  const sc = get('b_approved'), D = F.derive(sc.events, M), beats = beatsOf('b_approved', {finished: true});
  const at = beats.findIndex(b => b.view === 'execute' && b.vp.step === 3);
  assert.ok(at > 0);
  beats.forEach((b, i) => assert.strictEqual(P.frozenAt(beats, i, D), i >= at, 'step ' + i));
  for (const n of ['b', 'b_rejected', 'a1', 'a2']) {
    const bs = beatsOf(n, {finished: true});
    assert.strictEqual(P.frozenAt(bs, bs.length - 1, F.derive(get(n).events, M)), false, n);
  }
});

test('map: approval waits are marked human, conflicts and refusals bad', () => {
  const tone = (n, pick) => P.toneOf(beatsOf(n, {finished: true}).find(pick), F.derive(get(n).events, M), {}).tone;
  assert.strictEqual(tone('b', b => b.view === 'approval'), 'human');
  assert.strictEqual(tone('a7', b => b.view === 'refusal'), 'bad');
  assert.strictEqual(tone('c', b => b.view === 'compare' && b.vp.step === 1), 'bad');
  assert.strictEqual(tone('b', b => b.view === 'compare' && b.vp.step === 1), '');
  assert.strictEqual(tone('b_approved', b => b.view === 'execute' && b.vp.step === 3), 'ok');
});

test('map: the timeline phases cover every stage once, in order', () => {
  assert.deepStrictEqual(P.PHASES.flatMap(p => p.stages), [...Array(STAGE_COUNT).keys()]);
});

console.log(`${passed} JS checks passed`);
