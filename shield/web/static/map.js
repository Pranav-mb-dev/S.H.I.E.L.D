/* S.H.I.E.L.D. web walkthrough: the flow map.
 *
 * The top half is pure (no DOM) and tested in Node: where things sit, which line a step travels,
 * and how a step should feel (blocked, human, confirmed). create() draws it as SVG and moves the
 * pulse. The gateway is drawn as a wall in front of the bank because every bank read and write
 * goes through it. All text is set with textContent. */
(function (root) {
  'use strict';

  const PHASES = [
    {t: 'Plan', stages: [0, 1, 2]},
    {t: 'Investigate', stages: [3, 4, 5]},
    {t: 'Decide', stages: [6, 7, 8, 9]},
    {t: 'Act', stages: [10, 11]}
  ];

  // Edges are point lists; `at` is where the step's label sits. An edge is travelled backwards
  // when the step goes the other way. x-bank edges cross the wall, x-gw edges stop at it.
  const LAYOUTS = {
    wide: {
      w: 1200, h: 424, nw: 150, nh: 64, fs: 15, labelW: 1180,
      nodes: {cli: [95, 120], orc: [345, 120], cmp: [590, 120], exe: [835, 120], sup: [345, 292], wrk: [590, 292], bank: [1118, 206]},
      wall: {x: 985, y: 62, w: 40, h: 276, axis: 'x'},
      log: {x: 20, y: 374, w: 1160, h: 38},
      zones: [
        {t: 'TRUSTED CODE', z: 'code', x: 255, y: 62, w: 670, h: 104},
        {t: 'AI AGENTS · UNTRUSTED', z: 'llm', x: 255, y: 234, w: 425, h: 104}
      ],
      edges: {
        'cli-orc': {p: [[170, 120], [270, 120]], at: [220, 100]},
        'orc-gw': {p: [[400, 152], [400, 190], [985, 190]], at: [760, 190]},
        'orc-bank': {p: [[400, 152], [400, 190], [1050, 190]], at: [760, 190]},
        'orc-sup': {p: [[320, 152], [320, 260]], at: [320, 200]},
        'sup-wrk': {p: [[420, 292], [515, 292]], at: [467, 244]},
        'cmp-sup': {p: [[550, 152], [550, 212], [380, 212], [380, 260]], at: [467, 212]},
        'wrk-cmp': {p: [[610, 260], [610, 152]], at: [610, 212]},
        'sup-exe': {p: [[375, 324], [375, 352], [790, 352], [790, 152]], at: [590, 352]},
        'wrk-gw': {p: [[665, 292], [985, 292]], at: [825, 268]},
        'wrk-bank': {p: [[665, 292], [1118, 292], [1118, 238]], at: [825, 268]},
        'exe-gw': {p: [[910, 120], [985, 120]], at: [1096, 82]},
        'exe-bank': {p: [[910, 120], [1118, 120], [1118, 174]], at: [1096, 82]},
        'exe-cli': {p: [[835, 88], [835, 32], [95, 32], [95, 88]], at: [465, 32]},
        'cmp-cli': {p: [[590, 88], [590, 32], [95, 32], [95, 88]], at: [342, 32]},
        'exe-log': {p: [[870, 152], [870, 374]], at: [870, 236]},
        'sup-log': {p: [[310, 324], [310, 374]], at: [310, 352]},
        'cli-log': {p: [[95, 152], [95, 374]], at: [95, 262]}
      }
    },
    tall: {
      w: 380, h: 560, nw: 108, nh: 54, fs: 13, labelW: 372,
      nodes: {cli: [190, 40], orc: [66, 150], cmp: [190, 150], exe: [314, 150], sup: [66, 278], wrk: [190, 278], bank: [190, 446]},
      wall: {x: 10, y: 356, w: 360, h: 30, axis: 'y'},
      log: {x: 4, y: 512, w: 372, h: 40},
      zones: [
        {t: 'TRUSTED CODE', z: 'code', x: 4, y: 100, w: 372, h: 84},
        {t: 'AI AGENTS · UNTRUSTED', z: 'llm', x: 4, y: 228, w: 248, h: 84}
      ],
      edges: {
        'cli-orc': {p: [[136, 40], [66, 40], [66, 123]], at: [80, 82]},
        'orc-gw': {p: [[110, 177], [110, 206], [128, 206], [128, 356]], at: [110, 206]},
        'orc-bank': {p: [[110, 177], [110, 206], [128, 206], [128, 446], [136, 446]], at: [110, 206]},
        'orc-sup': {p: [[56, 177], [56, 251]], at: [90, 206]},
        'sup-wrk': {p: [[120, 278], [136, 278]], at: [128, 328]},
        'cmp-sup': {p: [[170, 177], [170, 206], [82, 206], [82, 251]], at: [128, 206]},
        'wrk-cmp': {p: [[200, 251], [200, 177]], at: [200, 206]},
        'sup-exe': {p: [[90, 305], [90, 328], [276, 328], [276, 177]], at: [190, 328]},
        'wrk-gw': {p: [[190, 305], [190, 356]], at: [190, 332]},
        'wrk-bank': {p: [[190, 305], [190, 419]], at: [190, 332]},
        'exe-gw': {p: [[314, 177], [314, 356]], at: [306, 262]},
        'exe-bank': {p: [[314, 177], [314, 446], [244, 446]], at: [306, 262]},
        'exe-cli': {p: [[314, 123], [314, 40], [244, 40]], at: [290, 82]},
        'cmp-cli': {p: [[190, 123], [190, 67]], at: [190, 84]},
        'exe-log': {p: [[350, 177], [350, 512]], at: [310, 262]},
        'sup-log': {p: [[30, 305], [30, 512]], at: [74, 332]},
        'cli-log': {p: [[136, 28], [2, 28], [2, 512]], at: [64, 206]}
      }
    }
  };

  /** Which line this step travels. stopAt is the failed check, or 0 when nothing was blocked. */
  function routeOf(b, D) {
    if (b.from === b.to) return {self: b.from};
    if (b.to === 'gw') {
      if (b.view === 'deny') {
        const d = ((D && D.denials) || [])[b.vp.di];
        return {edge: b.from + '-gw', back: false, gate: true, stopAt: d ? d.check : 1};
      }
      return {edge: b.from + '-bank', back: false, gate: true, stopAt: 0};
    }
    if (b.from === 'gw') return {edge: b.to + '-bank', back: true, gate: false, stopAt: 0};
    const ab = b.from + '-' + b.to, has = LAYOUTS.wide.edges[ab];
    return {edge: has ? ab : b.to + '-' + b.from, back: !has, gate: b.to === 'bank', stopAt: 0};
  }

  /** How the step should feel: tone is '', 'bad', 'human' or 'ok'; stamp is a short callout. */
  function toneOf(b, D, ctx) {
    const r = (tone, stamp) => ({tone, stamp: stamp || ''});
    switch (b.view) {
      case 'deny': {
        const d = D.denials[b.vp.di];
        return r('bad', 'Blocked at check ' + (d ? d.check : '?'));
      }
      case 'refusal': return r('bad', 'Refused and logged');
      case 'compare': return b.vp.step >= 1 && D.counts.conflicts ? r('bad', 'Workers disagree') : r('');
      case 'approval': return b.vp.step === 0 ? r('human', 'A human decides') : r('human', 'Approved by a human');
      case 'execute': {
        if (b.vp.step < 3) return r('');
        const rb = D.exec.readback || {};
        return rb.confirmed ? r('ok', b.vp.step === 3 ? 'Write confirmed' : 'Case complete') : r('bad', 'Write not confirmed');
      }
      case 'ended': {
        if (b.vp.rejected) return r('human', 'Rejected by a human');
        const st = (D.stop || {}).status;
        return st === 'ESCALATED' || st === 'FAILED' || b.label === 'ESCALATED' ? r('bad', 'Stopped for a human') : r('');
      }
      case 'verify': return ctx && ctx.verify ? (ctx.verify.ok ? r('ok', 'Log verified') : r('bad', 'Log check failed')) : r('');
      default: return r('');
    }
  }

  /** True once playback has reached the read-back that observed the frozen account. */
  function frozenAt(beats, cur, D) {
    const rb = D && D.exec && D.exec.readback;
    if (!rb || rb.observed !== 'FROZEN') return false;
    const k = beats.findIndex(b => b.view === 'execute' && b.vp.step >= 3);
    return k >= 0 && cur >= k;
  }

  /** SVG path through the points, with rounded corners. */
  function pathOf(pts, rad) {
    let d = 'M' + pts[0].join(' ');
    for (let i = 1; i < pts.length - 1; i++) {
      const [a, b, c] = [pts[i - 1], pts[i], pts[i + 1]];
      const la = Math.hypot(b[0] - a[0], b[1] - a[1]), lc = Math.hypot(c[0] - b[0], c[1] - b[1]);
      const r = Math.min(rad, la / 2, lc / 2);
      d += ` L${b[0] + (a[0] - b[0]) * r / la} ${b[1] + (a[1] - b[1]) * r / la} Q${b[0]} ${b[1]} ${b[0] + (c[0] - b[0]) * r / lc} ${b[1] + (c[1] - b[1]) * r / lc}`;
    }
    return d + ' L' + pts[pts.length - 1].join(' ');
  }

  // ---------- drawing ----------
  const NS = 'http://www.w3.org/2000/svg';
  const CHECKS = 14, BEFORE_CALL = 8;       // checks 1 to 8 pass before the bank tool is called

  function create(svg, nodes) {
    const narrow = matchMedia('(max-width: 760px)'), calm = matchMedia('(prefers-reduced-motion: reduce)');
    const meta = {}; nodes.forEach(n => { meta[n.id] = n; });
    let L, el, raf = 0, last = null;

    function add(parent, tag, attrs, text) {
      const e = document.createElementNS(NS, tag);
      for (const k in attrs) e.setAttribute(k, attrs[k]);
      if (text !== undefined) e.textContent = text;
      parent.appendChild(e);
      return e;
    }

    function build() {
      cancelAnimationFrame(raf);
      L = LAYOUTS[narrow.matches ? 'tall' : 'wide'];
      svg.textContent = '';
      svg.setAttribute('viewBox', `0 0 ${L.w} ${L.h}`);
      svg.setAttribute('class', 'map ' + (narrow.matches ? 'tall' : 'wide'));
      el = {nodes: {}, edges: {}, dots: [], ticks: []};

      L.zones.forEach(z => add(svg, 'rect', {class: 'zone ' + z.z, x: z.x, y: z.y, width: z.w, height: z.h, rx: 14}));
      const lines = add(svg, 'g', {});
      for (const id in L.edges) {
        const d = pathOf(L.edges[id].p, 12);
        el.edges[id] = add(lines, 'path', {class: 'edge', d});
        if (/-gw$/.test(id)) el.edges[id].style.display = 'none';   // the -bank edge covers it
      }
      L.zones.forEach(z => add(svg, 'text', {class: 'zt ' + z.z, x: z.x + 12, y: z.y + 16}, z.t));   // over the lines
      el.trace = add(svg, 'path', {class: 'trace'});

      const w = L.wall, flat = w.axis === 'y', g = el.wall = add(svg, 'g', {class: 'wall'});
      add(g, 'rect', {class: 'wb', x: w.x, y: w.y, width: w.w, height: w.h, rx: 8});
      if (flat) add(g, 'text', {class: 'wt', x: w.x + 12, y: w.y + w.h / 2 + 4}, 'POLICY GATEWAY');
      else {
        add(g, 'text', {class: 'wt', x: w.x + w.w / 2, y: w.y - 22, 'text-anchor': 'middle'}, 'POLICY GATEWAY');
        add(g, 'text', {class: 'ws', x: w.x + w.w / 2, y: w.y - 8, 'text-anchor': 'middle'}, 'code · 14 checks');
      }
      for (let i = 0; i < CHECKS; i++) {
        const cx = flat ? w.x + 152 + i * 14.5 : w.x + w.w / 2, cy = flat ? w.y + w.h / 2 : w.y + 21 + i * 18;
        el.dots.push(add(g, 'circle', {class: 'ck', cx, cy, r: flat ? 4 : 4.5}));
      }

      const lg = L.log; el.log = add(svg, 'g', {class: 'lband'});
      add(el.log, 'rect', {class: 'lb', x: lg.x, y: lg.y, width: lg.w, height: lg.h, rx: 8});
      add(el.log, 'text', {class: 'lt', x: lg.x + 12, y: lg.y + (flat ? 15 : lg.h / 2 + 4)}, 'AUDIT LOG');
      el.count = add(el.log, 'text', {class: 'ln', x: lg.x + lg.w - 12, y: lg.y + (flat ? 15 : lg.h / 2 + 4), 'text-anchor': 'end'}, '');
      el.ticksG = add(el.log, 'g', {});

      for (const id in L.nodes) {
        const [x, y] = L.nodes[id], n = meta[id];
        const g2 = el.nodes[id] = add(svg, 'g', {class: 'nd ' + n.z});
        const nw = id === 'bank' && !flat ? 136 : L.nw;
        add(g2, 'rect', {class: 'halo', x: x - nw / 2 - 5, y: y - L.nh / 2 - 5, width: nw + 10, height: L.nh + 10, rx: 14});
        add(g2, 'rect', {class: 'bx', x: x - nw / 2, y: y - L.nh / 2, width: nw, height: L.nh, rx: 10});
        const short = {cli: 'You', exe: 'Executor', wrk: 'Workers ×3'}[id] || n.n;
        const sub = {cli: 'human', orc: 'code', sup: 'LLM', wrk: 'LLM', cmp: 'code', exe: 'code · only writer', bank: 'systems of record'}[id];
        add(g2, 'text', {class: 'nt', x, y: y - 2, 'text-anchor': 'middle', 'font-size': L.fs}, short);
        const s = add(g2, 'text', {class: 'ns', x, y: y + 16, 'text-anchor': 'middle', 'font-size': flat ? 10.5 : 12}, sub);
        if (id === 'bank') el.bankSub = s;
      }

      el.ring = add(svg, 'circle', {class: 'ring', r: 10});
      el.pulse = add(svg, 'circle', {class: 'pulse', r: flat ? 6 : 7});
      el.tag = add(svg, 'g', {class: 'ptag'});
      el.tagBox = add(el.tag, 'rect', {height: 24, y: -12, rx: 12});
      el.tagText = add(el.tag, 'text', {'text-anchor': 'middle', y: 4.5});
    }

    /** Length along the path at which it meets the wall (the whole path if it never does). */
    function wallAt(path, total) {
      const w = L.wall, lim = w.axis === 'x' ? w.x : w.y;
      for (let s = 0; s <= total; s += 2) {
        const p = path.getPointAtLength(s);
        if ((w.axis === 'x' ? p.x : p.y) >= lim - 7) return s;
      }
      return total;
    }

    function dots(upto, failed) {
      el.dots.forEach((d, i) => { d.setAttribute('class', 'ck' + (failed === i + 1 ? ' no' : i < upto ? ' yes' : '')); });
    }

    function showTag(text, at) {
      el.tagText.textContent = text;
      const w = Math.min(L.labelW, String(text).length * 7.3 + 22);   // monospace, so no need to measure
      const x = Math.max(w / 2 + 2, Math.min(L.w - w / 2 - 2, at[0]));
      el.tagBox.setAttribute('width', w); el.tagBox.setAttribute('x', -w / 2);
      el.tag.setAttribute('transform', `translate(${x} ${at[1]})`);
    }

    function logTicks(log, upto, typeClass) {
      const lg = L.log, flat = L.wall.axis === 'y';
      const x0 = flat ? lg.x + 12 : lg.x + 104, span = flat ? lg.w - 24 : lg.w - 200;
      const gap = Math.min(16, span / Math.max(1, log.length));
      el.ticksG.textContent = '';
      let n = 0;
      log.forEach((e, i) => {
        if (e.i > upto) return;
        n++;
        add(el.ticksG, 'rect', {class: 'tk ' + typeClass(e.t), x: x0 + i * gap, y: flat ? lg.y + 23 : lg.y + 12, width: Math.max(1.5, gap - 3), height: flat ? 10 : 14, rx: 2});
      });
      el.count.textContent = n + (n === 1 ? ' entry' : ' entries');
    }

    /** Draw step `cur`. s = {beats, cur, D, ctx, speed, typeClass}; animate=false shows its end state. */
    function show(s, animate) {
      last = s;
      cancelAnimationFrame(raf);
      const b = s.beats[s.cur], r = routeOf(b, s.D), tone = toneOf(b, s.D, s.ctx).tone;
      const zone = (meta[b.from] || {}).z || 'code';

      const used = new Set();
      for (let i = 0; i < s.cur; i++) { const u = routeOf(s.beats[i], s.D); if (u.edge) used.add(u.edge.replace(/-gw$/, '-bank')); }
      for (const id in el.edges) el.edges[id].setAttribute('class', 'edge' + (used.has(id) ? ' used' : ''));
      svg.dataset.tone = tone;
      svg.dataset.focus = b.view === 'approval' ? 'human' : '';

      const frozen = frozenAt(s.beats, s.cur, s.D);
      el.nodes.bank.classList.toggle('frozen', frozen);
      el.bankSub.textContent = frozen ? '🔒 account FROZEN' : 'systems of record';
      logTicks(s.D.log, b.log, s.typeClass);

      const light = id => {
        for (const k in el.nodes) el.nodes[k].classList.toggle('on', k === id || k === b.from);
        el.wall.classList.toggle('on', id === 'gw' || b.from === 'gw' || !!r.gate);
        el.log.classList.toggle('on', id === 'log' || b.from === 'log');
      };
      el.wall.classList.remove('hit');
      el.ring.setAttribute('class', 'ring');
      el.tag.setAttribute('class', 'ptag ' + zone + (tone === 'bad' ? ' bad' : ''));
      el.pulse.setAttribute('class', 'pulse ' + zone);
      el.trace.setAttribute('class', 'trace ' + zone);
      dots(0);

      if (r.self) {
        const [x, y] = L.nodes[r.self];
        el.trace.removeAttribute('d'); el.pulse.style.opacity = 0;
        showTag(b.label, [x, y - L.nh / 2 - 13]);
        light(r.self);
        return;
      }

      const edge = L.edges[r.edge], pts = r.back ? edge.p.slice().reverse() : edge.p;
      el.trace.setAttribute('d', pathOf(pts, 12));
      const total = el.trace.getTotalLength(), stop = r.gate ? wallAt(el.trace, total) : total;
      el.trace.style.strokeDasharray = total + ' ' + total;
      el.pulse.style.opacity = 1;
      showTag(b.label, edge.at);

      const place = len => {
        const p = el.trace.getPointAtLength(len);
        el.trace.style.strokeDashoffset = total - len;
        el.pulse.setAttribute('cx', p.x); el.pulse.setAttribute('cy', p.y);
        return p;
      };
      const finish = () => {
        const p = place(r.stopAt ? stop : total);
        light(b.to === 'gw' && !r.stopAt ? 'bank' : b.to);
        if (r.stopAt) {
          dots(r.stopAt - 1, r.stopAt);
          el.wall.classList.add('hit');
          el.pulse.setAttribute('class', 'pulse bad'); el.trace.setAttribute('class', 'trace bad');
          el.ring.setAttribute('cx', p.x); el.ring.setAttribute('cy', p.y); el.ring.setAttribute('class', 'ring go');
        } else if (r.gate) dots(CHECKS);
      };
      if (!animate || calm.matches) { finish(); return; }

      light(b.from);
      // travel to the wall, pause while the checks light up, then go on to the bank
      const k = s.speed || 1, ease = t => (t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2);
      const go = 850 * k, hold = r.gate ? 800 * k : 0, after = r.gate && !r.stopAt ? 600 * k : 0;
      const pass = r.stopAt ? r.stopAt - 1 : BEFORE_CALL;
      let t0 = 0;
      place(0);
      const step = now => {
        if (!t0) t0 = now;
        const t = now - t0;
        if (t < go) place(stop * ease(t / go));
        else if (t < go + hold) { place(stop); dots(Math.ceil(pass * (t - go) / hold)); }
        else if (t < go + hold + after) {
          const q = (t - go - hold) / after;
          place(stop + (total - stop) * ease(q)); dots(BEFORE_CALL + Math.floor((CHECKS - BEFORE_CALL) * q));
        } else { finish(); return; }
        raf = requestAnimationFrame(step);
      };
      raf = requestAnimationFrame(step);
    }

    build();
    narrow.addEventListener('change', () => { build(); if (last) show(last, false); });
    return {show};
  }

  const api = {PHASES, LAYOUTS, routeOf, toneOf, frozenAt, pathOf, create};
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.ShieldMap = api;
})(typeof window !== 'undefined' ? window : globalThis);
