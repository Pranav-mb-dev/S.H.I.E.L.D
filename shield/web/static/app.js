/* S.H.I.E.L.D. web walkthrough: controller. Starts runs, polls their events, and plays the steps
 * that flow.js builds from them. Step content comes from views.js; everything dynamic is escaped
 * there. This file only touches the DOM with textContent or with HTML those views produced. */
(function () {
  'use strict';
  const F = window.ShieldFlow, W = window.ShieldViews;
  const $ = s => document.querySelector(s);
  const esc = W.esc;

  let M = null, run = null, state = null, events = [], beats = [], D = null;
  let cur = 0, playing = false, waiting = false, timer = null, tickTimer = null, verify = null, verifying = false;
  let pollToken = 0, lastShownLog = -1, stateAt = Date.now();

  const rail = $('#rail'), lanes = $('#lanes');

  async function api(method, path, body) {
    const opt = {method, headers: {}};
    if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
    let r;
    try { r = await fetch(path, opt); } catch (e) { return {ok: false, status: 0, data: {error: 'cannot reach the server'}}; }
    let data = {};
    try { data = await r.json(); } catch (e) { data = {error: 'unexpected reply'}; }
    return {ok: r.ok, status: r.status, data};
  }

  // ---------- static parts ----------
  F.STAGES.forEach((s, i) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.innerHTML = `<span class="n">${i + 1}</span><span>${esc(s.t)}</span>`;
    b.onclick = () => { const k = beats.findIndex(x => x.s === i); if (k >= 0) go(k); };
    rail.appendChild(b);
  });
  F.NODES.forEach(n => {
    const d = document.createElement('div');
    d.className = 'node ' + n.z; d.id = 'n-' + n.id;
    d.innerHTML = `<b>${esc(n.n)}</b><small>${esc(n.s)}</small>`;
    lanes.appendChild(d);
  });
  const pkt = document.createElement('div'); pkt.className = 'pkt'; lanes.appendChild(pkt);
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;

  function center(id) {
    const e = $('#n-' + id), r = lanes.getBoundingClientRect(), b = e.getBoundingClientRect();
    return {x: b.left - r.left + b.width / 2, y: b.top - r.top - 4};
  }
  function sendPacket(b) {
    document.querySelectorAll('.node').forEach(n => n.classList.remove('on'));
    $('#n-' + b.from).classList.add('on'); $('#n-' + b.to).classList.add('on');
    const A = center(b.from), Z = center(b.to), spd = +$('#spd').value;
    const z = F.NODES.find(n => n.id === b.from).z;
    pkt.className = 'pkt ' + (z === 'llm' ? 'llm' : z === 'human' ? 'human' : '');
    pkt.textContent = b.label;
    pkt.style.transition = 'none'; pkt.style.left = A.x + 'px'; pkt.style.top = A.y + 'px'; pkt.style.opacity = 1;
    if (reduce) { pkt.style.left = Z.x + 'px'; pkt.style.top = Z.y + 'px'; return; }
    void pkt.offsetWidth;
    pkt.style.transition = `left ${0.9 * spd}s ease, top ${0.9 * spd}s ease, opacity .4s ${1.5 * spd}s`;
    pkt.style.left = Z.x + 'px'; pkt.style.top = Z.y + 'px';
    const at = cur;
    setTimeout(() => { if (cur === at) pkt.style.opacity = 0; }, 1700 * spd);
  }

  const TYPE_CLASS = t => ({TOOL_CALL_INTENT: 'c1', TOOL_RESULT: 'c1', LLM_CALL: 'c2', ORDER: 'c1', PLAN_LOCKED: 'c1', CASE_STATUS: 'c0', PACK: 'c1', COMPARISON: 'c1', PROPOSAL: 'c2', APPROVAL_REQUESTED: 'c5', STOP: 'c0', CHECKPOINT: 'c4', APPROVED: 'c5', REJECTED: 'c3', DENIAL: 'c3', POLICY_TAMPERED: 'c3', ACTION_INTENT: 'c3', ACTION_RESULT: 'c4', READBACK: 'c4'})[t] || 'c0';

  function renderLog(upto) {
    const box = $('#logbox');
    const rows = D ? D.log.filter(e => e.i <= upto) : [];
    if (rows.length < box.children.length) { box.textContent = ''; }
    for (let i = box.children.length; i < rows.length; i++) {
      const e = rows[i], r = document.createElement('div');
      r.className = 'lr new';
      r.innerHTML = `<span class="i">${esc(e.i)}</span><span class="y ${TYPE_CLASS(e.t)}">${esc(e.t)}</span><span class="a">${esc(String(e.a).replace(/^CASE-[A-Z]+-/, ''))}</span><span>${esc(e.s)}</span><span class="hh">${esc(e.h)} ← ${esc(e.p)}</span>`;
      box.appendChild(r);
    }
    $('#logn').textContent = rows.length + ' of ' + (D ? D.log.length : 0) + ' entries so far';
    if (rows.length > lastShownLog) box.scrollTop = box.scrollHeight;
    lastShownLog = rows.length;
  }

  function policyFor() {
    if (!(state && state.relax_time)) return M.policy;
    const k = M.time_factor, P = JSON.parse(JSON.stringify(M.policy));
    [P.global_budget, P.supervisor_budget, ...Object.values(P.role_budgets)].forEach(b => { b.seconds *= k; });
    return P;
  }

  function ctx() {
    return {mode: state ? state.mode : 'stub', case: state ? state.case : '', verify, finished: !!state && state.phase === 'done', providerError: state ? state.provider_error : null};
  }

  function setBadges() {
    const b = $('#modeBadge'), s = $('#modeSub');
    if (!state) { b.textContent = 'NO RUN YET'; b.className = 'badge'; s.textContent = 'control layer real'; return; }
    if (state.mode === 'live') {
      b.textContent = 'LIVE MODE'; b.className = 'badge stub'; b.style.background = 'var(--ok)'; b.style.borderColor = 'var(--ok)';
      s.textContent = 'real model · ' + (state.provider || 'gemini');
    } else {
      b.textContent = 'STUB MODE'; b.className = 'badge stub'; b.style.background = ''; b.style.borderColor = '';
      s.textContent = 'agents scripted · control layer real';
    }
  }

  function intro() {
    $('#sk').textContent = ''; $('#st').textContent = 'Pick a scenario and press Run';
    $('#sw').textContent = 'The page shows the real flow as it happens: supervisor, workers, gateway, comparator, executor, human approval, audit log.';
    $('#sr').textContent = '';
    $('#cap').textContent = 'Nothing has run yet.';
    $('#detail').innerHTML = `<div class="card intro"><h4>How this works</h4><ol>
      <li><b>Stub mode</b> runs the project's real control layer with scripted stand-ins for the LLM agents. It is instant, free and repeatable, and it includes attack scenarios.</li>
      <li><b>Live mode</b> uses a real model (needs a key in your local .env) for the supervisor and workers. Everything else is identical.</li>
      <li>A run stops at the human approval step. You approve or reject with a demo PIN; only then does the executor write.</li></ol></div>`;
  }

  function render() {
    setBadges();
    if (!beats.length) {
      if (!run) intro();
      else {
        $('#sk').textContent = ''; $('#st').textContent = 'Starting…'; $('#sw').textContent = ''; $('#sr').textContent = '';
        $('#cap').textContent = state && state.phase === 'failed' ? 'The run stopped: ' + (state.error || '') : 'Waiting for the first steps…';
        $('#detail').innerHTML = '';
      }
      $('#cnt').textContent = '0 / 0'; renderLog(-1);
      [...rail.children].forEach(e => { e.className = ''; });
      return;
    }
    cur = Math.max(0, Math.min(cur, beats.length - 1));
    const b = beats[cur], s = F.STAGES[b.s];
    $('#sk').textContent = 'Stage ' + (b.s + 1) + ' of ' + F.STAGES.length;
    $('#st').textContent = s.t; $('#sw').textContent = s.w; $('#sr').textContent = 'In the project: ' + s.r;
    $('#cap').textContent = b.cap.replace(/`/g, '');
    $('#cnt').textContent = (cur + 1) + ' / ' + beats.length + (state && state.phase === 'running' ? '+' : '');
    $('#scrub').max = Math.max(0, beats.length - 1); $('#scrub').value = cur;
    [...rail.children].forEach((e, i) => { e.className = i < b.s ? 'done' : i === b.s ? 'cur' : ''; e.setAttribute('aria-current', i === b.s ? 'step' : 'false'); });
    let html = '';
    if (cur === beats.length - 1 && state && state.phase === 'running') html += `<div class="wait" id="waitmsg">⏳ waiting for the next step… <span id="waitsec"></span></div>`;
    html += W.render(b.view, b.vp, D, policyFor(), ctx());
    $('#detail').innerHTML = html;
    sendPacket(b); renderLog(b.log);
    updatePlayButton();
  }

  function updatePlayButton() {
    const b = $('#play');
    const atEnd = cur >= beats.length - 1 && !(state && (state.phase === 'running' || state.phase === 'starting'));
    b.textContent = playing ? '❚❚ Pause' : (atEnd && beats.length ? '↻ Replay' : '▶ Play');
    b.setAttribute('aria-label', playing ? 'Pause' : 'Play');
  }

  // ---------- playback ----------
  function schedule() {
    clearTimeout(timer);
    if (!playing || !beats.length) return;
    timer = setTimeout(() => {
      if (cur < beats.length - 1) { cur++; render(); schedule(); }
      else if (state && (state.phase === 'running' || state.phase === 'starting')) { waiting = true; }
      else if (state && state.phase === 'awaiting_approval') { waiting = true; }
      else { playing = false; updatePlayButton(); }
    }, beats[cur].dur * +$('#spd').value);
  }
  function go(i) { cur = Math.max(0, Math.min(Math.max(0, beats.length - 1), i)); waiting = false; render(); if (playing) schedule(); }
  function setPlaying(p) {
    playing = p; clearTimeout(timer); waiting = false;
    if (p && beats.length && cur >= beats.length - 1 && state && state.phase === 'done') { cur = 0; lastShownLog = -1; $('#logbox').textContent = ''; render(); }
    if (p) schedule();
    updatePlayButton();
  }
  $('#play').onclick = () => setPlaying(!playing);
  $('#next').onclick = () => go(cur + 1);
  $('#prev').onclick = () => go(cur - 1);
  $('#live').onclick = () => go(beats.length - 1);
  $('#scrub').oninput = e => go(+e.target.value);
  $('#spd').onchange = () => { document.documentElement.style.setProperty('--spd', $('#spd').value); if (playing) schedule(); render(); };
  addEventListener('keydown', e => {
    if (/INPUT|SELECT|TEXTAREA/.test(e.target.tagName)) return;
    if (e.key === 'ArrowRight') { e.preventDefault(); go(cur + 1); }
    else if (e.key === 'ArrowLeft') { e.preventDefault(); go(cur - 1); }
    else if (e.key === ' ' && e.target.tagName !== 'BUTTON') { e.preventDefault(); setPlaying(!playing); }
  });
  addEventListener('resize', () => { if (beats.length) sendPacket(beats[cur]); });

  // ---------- runs ----------
  function refresh() {
    stateAt = Date.now();
    beats = F.buildBeats(events, ctx());
    D = F.derive(events, policyFor());
    $('#scrub').max = Math.max(0, beats.length - 1);
    if (playing && waiting && cur < beats.length - 1) { waiting = false; cur++; render(); schedule(); }
    else render();
    $('#approvalPanel').hidden = !(state && state.phase === 'awaiting_approval');
    const rs = $('#runstate');
    if (state) {
      const label = {starting: 'starting…', running: 'running…', awaiting_approval: 'waiting for a human', done: 'finished · ' + (state.status || ''), failed: 'failed'}[state.phase] || state.phase;
      rs.textContent = label; rs.className = 'badge' + (state.phase === 'failed' ? ' bad' : state.phase === 'done' ? ' ok' : '');
    }
  }

  async function poll(token, runId) {
    let after = 0;
    while (token === pollToken) {
      const r = await api('GET', `/api/runs/${runId}/events?after=${after}&wait=8`);
      if (token !== pollToken) return;
      if (!r.ok) { $('#runstate').textContent = r.data.error || 'connection lost'; $('#runstate').className = 'badge bad'; return; }
      if (r.data.events.length) { events = events.concat(r.data.events); after = r.data.next; }
      state = r.data.state;
      refresh();
      if (state.phase === 'done' || state.phase === 'failed') break;
      if (!r.data.events.length) await new Promise(res => setTimeout(res, 250));
    }
    if (token === pollToken && state && state.phase === 'done' && !verify && !verifying) doVerify(token, runId);
  }

  async function doVerify(token, runId) {
    verifying = true;
    const r = await api('POST', `/api/runs/${runId}/verify`, {});
    verifying = false;
    if (token !== pollToken) return;
    verify = r.ok ? r.data : {ok: false, line: r.data.error || 'verification failed'};
    refresh();
  }

  async function startRun() {
    const mode = $('#mode').value;
    const body = {mode};
    if (mode === 'stub') body.preset = $('#preset').value;
    else { body.case = $('#case').value; if ($('#provider').value) body.provider = $('#provider').value; body.relax_time = $('#relax').checked; }
    $('#start').disabled = true;
    const rs = $('#runstate'); rs.textContent = 'starting…'; rs.className = 'badge';
    const r = await api('POST', '/api/runs', body);
    $('#start').disabled = false;
    if (!r.ok) { rs.textContent = r.data.error || 'could not start'; rs.className = 'badge bad'; return; }
    if (run) api('DELETE', '/api/runs/' + run.run);
    pollToken++; run = r.data; state = r.data; events = []; beats = []; verify = null; verifying = false;
    cur = 0; waiting = false; lastShownLog = -1; $('#logbox').textContent = ''; $('#approvalMsg').textContent = '';
    playing = true; render(); refresh(); schedule();
    poll(pollToken, run.run);
  }
  $('#start').onclick = startRun;

  $('#mode').onchange = syncMode;
  $('#preset').onchange = syncMode;
  function syncMode() {
    const live = $('#mode').value === 'live';
    $('#presetWrap').hidden = live; $('#caseWrap').hidden = !live; $('#provWrap').hidden = !live; $('#relaxWrap').hidden = !live; $('#livenote').hidden = !live;
    if (live) {
      const ok = M.live; const any = ok.gemini || ok.groq || ok.claude;
      $('#blurb').textContent = any ? 'Live runs use the model key from your local .env, or your AWS login for Claude.' : 'No model key was found (GEMINI_API_KEY or GROQ_API_KEY in .env, or an AWS login for Claude). The run will refuse to start and say what is missing.';
    } else {
      const p = M.presets.find(x => x.id === $('#preset').value);
      $('#blurb').textContent = p ? p.blurb : '';
    }
  }

  // ---------- approval ----------
  async function decide(decision) {
    if (!run) return;
    const msg = $('#approvalMsg');
    msg.className = ''; msg.textContent = 'sending…';
    const r = await api('POST', `/api/runs/${run.run}/approve`, {approver: $('#approver').value, pin: $('#pin').value, decision});
    $('#pin').value = '';
    if (r.ok && r.data.ok) { msg.className = 'ok'; msg.textContent = decision === 'reject' ? 'Rejected. The case is closed with no action.' : 'Approved: ' + (r.data.result || ''); }
    else { msg.className = 'bad'; msg.textContent = (r.data.error || r.data.detail || 'refused') + (r.data.denied ? ' (the refusal was logged)' : ''); }
  }
  $('#approve').onclick = () => decide('approve');
  $('#reject').onclick = () => decide('reject');

  setInterval(() => {
    const w = $('#waitsec');
    if (w && state) w.textContent = '(' + Math.round(state.elapsed + (Date.now() - stateAt) / 1000) + ' s into the run)';
  }, 1000);

  addEventListener('pagehide', () => { if (run) fetch('/api/runs/' + run.run, {method: 'DELETE', keepalive: true}); });

  // ---------- start ----------
  (async function init() {
    const r = await api('GET', '/api/meta');
    if (!r.ok) { $('#cap').textContent = 'Could not load the page data: ' + (r.data.error || ''); return; }
    M = r.data;
    $('#preset').innerHTML = M.presets.map(p => `<option value="${esc(p.id)}">${esc(p.title)}</option>`).join('');
    $('#case').innerHTML = Object.entries(M.cases).map(([k, v]) => `<option value="${esc(k)}">${esc(k)} · ${esc(v)}</option>`).join('');
    $('#approver').innerHTML = M.approvers.map(a => `<option value="${esc(a)}">${esc(a)}</option>`).join('');
    syncMode(); D = F.derive([], M.policy); render();
  })();
})();
