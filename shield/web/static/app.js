/* S.H.I.E.L.D. web walkthrough: controller. Starts runs, polls their events, and plays the steps
 * that flow.js builds from them. Step content comes from views.js; everything dynamic is escaped
 * there. This file only touches the DOM with textContent or with HTML those views produced. */
(function () {
  'use strict';
  const F = window.ShieldFlow, W = window.ShieldViews, P = window.ShieldMap;
  const $ = s => document.querySelector(s);
  const esc = W.esc;

  let M = null, run = null, state = null, events = [], beats = [], D = null;
  let cur = 0, playing = false, waiting = false, timer = null, tickTimer = null, verify = null, verifying = false;
  let pollToken = 0, lastShownLog = -1, stateAt = Date.now();
  let shownStep = null, shownHtml = null, runName = '';

  const rail = $('#rail'), map = P.create($('#map'), F.NODES);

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
  const stageBtns = [];
  P.PHASES.forEach(ph => {
    const g = document.createElement('div'), t = document.createElement('span'), row = document.createElement('div');
    g.className = 'phase'; g.style.flexGrow = ph.stages.length; t.className = 'pt'; t.textContent = ph.t; row.className = 'segs';
    ph.stages.forEach(i => {
      const b = document.createElement('button');
      b.type = 'button'; b.title = F.STAGES[i].t; b.setAttribute('aria-label', `Stage ${i + 1}: ${F.STAGES[i].t}`);
      b.onclick = () => { const k = beats.findIndex(x => x.s === i); if (k >= 0) go(k); };
      stageBtns[i] = b; row.appendChild(b);
    });
    g.append(t, row); rail.appendChild(g);
  });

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
    if (rows.length !== lastShownLog) box.scrollTop = box.scrollHeight;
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

  /** Show the launch cards, or the run. The run keeps going while the cards are open. */
  function showLaunch(on) {
    $('#launch').hidden = !on; $('#show').hidden = on; $('#dock').hidden = on;
    $('#choose').hidden = !run; $('#choose').textContent = on ? 'Back to this run' : 'Choose scenario';
    if (on) setPlaying(false);
  }

  function setDetail(html, moved) {
    const box = $('#detail');
    if (html !== shownHtml) { box.innerHTML = html; shownHtml = html; }
    if (moved) { box.classList.remove('in'); void box.offsetWidth; box.classList.add('in'); }
  }

  function render() {
    setBadges();
    $('#runname').textContent = runName;
    const running = !!state && (state.phase === 'running' || state.phase === 'starting');
    if (!beats.length) {
      shownStep = null;
      const failed = state && state.phase === 'failed';
      $('#sk').textContent = ''; $('#st').textContent = failed ? 'The run stopped' : 'Starting…'; $('#sw').textContent = ''; $('#sr').textContent = '';
      $('#cap').dataset.tone = failed ? 'bad' : ''; $('#stamp').textContent = '';
      $('#capText').textContent = failed ? (state.error || 'No reason was given.') : 'Waiting for the first steps…';
      setDetail('', false); $('#wait').hidden = true; $('#approvalPanel').hidden = true;
      $('#cnt').textContent = '0 / 0'; renderLog(-1);
      stageBtns.forEach(e => { e.className = ''; e.disabled = true; });
      return;
    }
    cur = Math.max(0, Math.min(cur, beats.length - 1));
    const b = beats[cur], s = F.STAGES[b.s], c = ctx(), tone = P.toneOf(b, D, c);
    // a refresh that did not change the step must not restart its animation
    const key = [cur, b.s, b.view, b.label, b.log].join('|'), moved = key !== shownStep;
    shownStep = key;
    $('#sk').textContent = 'Stage ' + (b.s + 1) + ' of ' + F.STAGES.length;
    $('#st').textContent = s.t; $('#sw').textContent = s.w; $('#sr').textContent = 'In the project: ' + s.r;
    $('#cap').dataset.tone = tone.tone; $('#stamp').textContent = tone.stamp;
    const cap = b.cap.replace(/`/g, '');
    if ($('#capText').textContent !== cap) $('#capText').textContent = cap;
    $('#cnt').textContent = (cur + 1) + ' / ' + beats.length + (state && state.phase === 'running' ? '+' : '');
    $('#scrub').max = Math.max(0, beats.length - 1); $('#scrub').value = cur;
    const reached = new Set(beats.map(x => x.s)), seen = new Set(beats.slice(0, cur + 1).map(x => x.s));
    stageBtns.forEach((e, i) => {
      e.disabled = !reached.has(i);
      e.className = i === b.s ? 'cur' : seen.has(i) ? 'done' : '';
      e.setAttribute('aria-current', i === b.s ? 'step' : 'false');
    });
    $('#wait').hidden = !(running && cur === beats.length - 1);
    const ask = beats.findIndex(x => x.view === 'approval');
    const panel = $('#approvalPanel'), wasHidden = panel.hidden;
    panel.hidden = !(state && state.phase === 'awaiting_approval' && ask >= 0 && cur >= ask);
    setDetail(W.render(b.view, b.vp, D, policyFor(), c), moved);
    if (wasHidden && !panel.hidden) panel.scrollIntoView({block: 'nearest'});   // the buttons must not sit under the controls
    if (moved) map.show({beats, cur, D, ctx: c, speed: +$('#spd').value, typeClass: TYPE_CLASS}, true);
    renderLog(b.log);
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
    if ($('#show').hidden || /INPUT|SELECT|TEXTAREA|SUMMARY/.test(e.target.tagName)) return;
    if (e.key === 'ArrowRight') { e.preventDefault(); go(cur + 1); }
    else if (e.key === 'ArrowLeft') { e.preventDefault(); go(cur - 1); }
    else if (e.key === ' ' && e.target.tagName !== 'BUTTON') { e.preventDefault(); setPlaying(!playing); }
  });
  $('#logp').addEventListener('toggle', () => { const b = $('#logbox'); b.scrollTop = b.scrollHeight; });
  $('#choose').onclick = () => showLaunch($('#launch').hidden);

  // ---------- runs ----------
  function refresh() {
    stateAt = Date.now();
    const first = !beats.length;
    beats = F.buildBeats(events, ctx());
    D = F.derive(events, policyFor());
    $('#scrub').max = Math.max(0, beats.length - 1);
    if (playing && waiting && cur < beats.length - 1) { waiting = false; cur++; render(); schedule(); }
    else { render(); if (first && playing) schedule(); }   // the first steps have just arrived
    const rs = $('#runstate');
    if (state) {
      const label = {starting: 'starting…', running: 'running…', awaiting_approval: 'waiting for a human', done: 'finished · ' + (state.status || ''), failed: 'failed'}[state.phase] || state.phase;
      rs.textContent = label; rs.className = 'badge' + (state.phase === 'failed' ? ' bad' : state.phase === 'done' && (state.status === 'COMPLETE' || state.status === 'CLOSED_NO_ACTION') ? ' ok' : '');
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
    if (mode === 'stub') body.preset = chosen();
    else { body.case = $('#case').value; if ($('#provider').value) body.provider = $('#provider').value; body.relax_time = $('#relax').checked; }
    $('#start').disabled = true;
    $('#startMsg').textContent = '';
    const r = await api('POST', '/api/runs', body);
    $('#start').disabled = false;
    if (!r.ok) { $('#startMsg').textContent = r.data.error || 'The run could not start.'; return; }
    if (run) api('DELETE', '/api/runs/' + run.run);
    pollToken++; run = r.data; state = r.data; events = []; beats = []; verify = null; verifying = false;
    cur = 0; waiting = false; lastShownLog = -1; $('#logbox').textContent = ''; $('#approvalMsg').textContent = '';
    const p = M.presets.find(x => x.id === body.preset);
    runName = p ? p.title : body.case;
    shownStep = null; shownHtml = null; showLaunch(false); scrollTo(0, 0); $('#play').focus({preventScroll: true});
    playing = true; refresh();
    poll(pollToken, run.run);
  }
  $('#start').onclick = startRun;

  $('#mode').onchange = syncMode;
  const chosen = () => { const c = document.querySelector('input[name=preset]:checked'); return c ? c.value : ''; };
  function syncMode() {
    const live = $('#mode').value === 'live';
    $('#presetWrap').hidden = live; $('#caseWrap').hidden = !live; $('#provWrap').hidden = !live; $('#relaxWrap').hidden = !live; $('#livenote').hidden = !live; $('#blurb').hidden = !live;
    if (live) {
      const ok = M.live; const any = ok.gemini || ok.groq || ok.claude;
      $('#blurb').textContent = any ? 'Live runs use the model key from your local .env, or your AWS login for Claude.' : 'No model key was found (GEMINI_API_KEY or GROQ_API_KEY in .env, or an AWS login for Claude). The run will refuse to start and say what is missing.';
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
    if (w && state && !$('#wait').hidden) w.textContent = '(' + Math.round(state.elapsed + (Date.now() - stateAt) / 1000) + ' s into the run)';
  }, 1000);

  addEventListener('pagehide', () => { if (run) fetch('/api/runs/' + run.run, {method: 'DELETE', keepalive: true}); });

  // ---------- start ----------
  (async function init() {
    const r = await api('GET', '/api/meta');
    if (!r.ok) { $('#startMsg').textContent = 'Could not load the page data: ' + (r.data.error || ''); $('#start').disabled = true; return; }
    M = r.data;
    $('#presetWrap').insertAdjacentHTML('beforeend', M.presets.map((p, i) => {
      const [kicker, ...rest] = p.title.split(' · '), attack = /^Attack/.test(p.title);
      return `<label class="pick${attack ? ' attack' : ''}"><input type="radio" name="preset" value="${esc(p.id)}"${i ? '' : ' checked'}><span class="kick">${esc(kicker)}</span><b>${esc(rest.join(' · ') || kicker)}</b><span class="pb">${esc(p.blurb)}</span></label>`;
    }).join(''));
    $('#case').innerHTML = Object.entries(M.cases).map(([k, v]) => `<option value="${esc(k)}">${esc(k)} · ${esc(v)}</option>`).join('');
    $('#approver').innerHTML = M.approvers.map(a => `<option value="${esc(a)}">${esc(a)}</option>`).join('');
    syncMode(); D = F.derive([], M.policy); setBadges();
  })();
})();
