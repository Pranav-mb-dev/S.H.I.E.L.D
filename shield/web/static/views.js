/* S.H.I.E.L.D. web walkthrough: the detail panel for each step.
 *
 * Each view is a pure function (vp, D, M, ctx) -> HTML string. D is the data derived from the
 * run's events (flow.js), M is the policy summary from /api/meta, ctx is {mode, case, verify}.
 * Every value that came from the run (and so, in live mode, possibly from a model or from
 * note text) goes through esc() before it reaches the markup. */
(function (root) {
  'use strict';

  const esc = s => String(s === undefined || s === null ? '' : s).replace(/[&<>"']/g,
    c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  const fmt = n => (typeof n === 'number' ? n.toLocaleString('en-US') : esc(n));
  const J = o => esc(JSON.stringify(o, null, 2));
  const roleName = r => String(r || '').replace(/_/g, ' ');
  const tag = (t, c) => `<span class="tag ${c}">${esc(t)}</span>`;
  const trustTag = t => tag(t === 'TRUSTED' ? 'TRUSTED' : 'UNTRUSTED', t === 'TRUSTED' ? 'T' : 'U');
  const orderMap = D => { const m = {}; D.orders.forEach(o => { m[o.id] = o; }); return m; };

  const GROUPS = ['Identity', 'Identity', 'Permission', 'Input', 'Input', 'Resources', 'Resources', 'Write-ahead', 'Execute', 'Output', 'Output', 'Output', 'Output', 'Output'];
  const CHECKS = [
    ['Order registered', 'role and case match the registry'],
    ['Order intact', 'hash, policy hash, not expired'],
    ['Tool permitted', 'policy, caller, order allow-list'],
    ['Arguments valid', 'keys, types, pattern, range'],
    ['Target allowed', 'order account or trusted lead'],
    ['Budget reserved', '1 call from order and case'],
    ['Policy unchanged', 'policy.yaml still matches'],
    ['Intent logged', 'BEFORE the call is made'],
    ['Tool invoked', 'timeout; READ tools retry'],
    ['Output valid', 'strict schema'],
    ['Raw output stored', 'by hash'],
    ['Fields labelled', 'TRUSTED / UNTRUSTED'],
    ['Result logged', 'before the worker sees it'],
    ['Budget reconciled', 'the call is spent either way']
  ];

  function ladder(detail, stopAt) {
    let h = '<div class="ladder">';
    CHECKS.forEach((c, i) => {
      const n = i + 1;
      let cls = 'pass tick', mk = '✔';
      if (stopAt) {
        if (n < stopAt) cls = 'pass tick';
        else if (n === stopAt) { cls = 'fail tick'; mk = '✘'; }
        else { cls = 'skip tick'; mk = '–'; }
      }
      const dt = detail(n) || c[1];
      h += `<div class="chk ${cls}" style="--d:${(i * 0.24).toFixed(2)}s"><span class="no">${n}</span><span class="grp">${GROUPS[i]}</span><span class="nm"><span class="mk">${mk}</span>${c[0]}</span><span class="dt">${esc(dt)}</span></div>`;
    });
    return h + '</div>';
  }
  function steps(rows, gap) {
    return '<div class="ladder">' + rows.map((r, i) => `<div class="chk pass tick" style="--d:${(i * (gap || 0.45)).toFixed(2)}s;grid-template-columns:30px minmax(0,1fr)"><span class="no">${i + 1}</span><span class="nm"><span class="mk">✔</span>${esc(r)}</span></div>`).join('') + '</div>';
  }

  function resultTable(call, M) {
    const out = call.out;
    if (!out) return '<p class="sub">The output was not captured.</p>';
    const spec = (M.tools[call.tool] || {}).fields || {};
    let rows;
    if (out.transactions) rows = out.transactions;
    else if (out.notes) rows = out.notes;
    else rows = [out];
    const keys = Object.keys(spec).filter(k => rows.some(r => r[k] !== undefined));
    let h = '<table><thead><tr>' + keys.map(k => `<th>${esc(k)}<br>${trustTag(spec[k])}</th>`).join('') + '</tr></thead><tbody>';
    rows.forEach(r => {
      h += '<tr>' + keys.map(k => `<td${k === 'amount' ? ' class="r"' : ''}>${esc(k === 'amount' ? fmt(r[k]) : r[k])}</td>`).join('') + '</tr>';
    });
    return h + '</tbody></table>';
  }

  function callDetail(ci, D, M) {
    const c = D.calls[ci], o = orderMap(D)[c.order] || {budget: {}, tools: [], lookback: '?'};
    const prior = D.calls.slice(0, ci).filter(x => x.order === c.order).length;
    const lead = c.args && c.args.account_id && c.args.account_id !== o.target;
    const f = (M.tools[c.tool] || {}).fields || {};
    const nT = Object.values(f).filter(v => v === 'TRUSTED').length, nU = Object.values(f).filter(v => v === 'UNTRUSTED').length;
    return n => ({
      1: c.order + ' is in the registry as ' + roleName(o.role),
      2: 'order hash ' + o.hash + '… matches; policy ' + D.policy + '…; not expired',
      3: c.tool + ' ∈ [' + o.tools.join(', ') + ']; worker may call it',
      4: JSON.stringify(c.args) + (c.args && c.args.days ? ' · days ≤ ' + o.lookback : ''),
      5: c.args && c.args.account_id ? (lead ? c.args.account_id + ' is a trusted lead from an earlier result' : c.args.account_id + ' is the order target') : 'case_id is this order\'s case',
      6: (prior + 1) + ' of ' + o.budget.calls + ' calls used on this order',
      7: 'policy ' + D.policy + '… unchanged',
      8: 'TOOL_CALL_INTENT written as log #' + c.intent,
      9: 'bank tool ran, no timeout',
      10: c.tool + ' output matches its schema',
      11: 'raw ' + c.raw + '… stored',
      12: nT + ' trusted fields, ' + nU + ' untrusted',
      13: 'TOOL_RESULT written as log #' + c.result,
      14: 'call spent, ledger reconciled'
    })[n];
  }

  const V = {};

  V.intake = (v, D, M, ctx) => {
    const c = D.case_raw || {};
    let h = `<div class="term"><div><span class="pr">$</span> shield run --case ${esc(ctx.case)} --mode ${esc(ctx.mode)}</div>`;
    if (v.step >= 1) h += '<div class="dim">→ run_case: get_case {"case_id": "' + esc(ctx.case) + '"}  (through the gateway, caller identity "executor")</div>';
    if (v.step >= 2) h += '<div class="ok">✔ case imported · case budget ledger opened</div>';
    h += '</div>';
    if (v.step >= 1) h += '<div class="card fade"><h4>get_case returned — labelled by policy.yaml</h4><table><tbody>' +
      ['case_id', 'subject_account', 'flagged_txn_id', 'opened_by', 'status'].map(k => `<tr><td class="mono">${k}</td><td class="mono">${esc(c[k])}</td><td>${trustTag(((M.tools.get_case || {}).fields || {})[k])}</td></tr>`).join('') + '</tbody></table></div>';
    if (v.step >= 2) h += `<div class="card fade"><h4>Budget ledger for this case</h4><div class="tiles">
      <div class="tile"><div class="big">${fmt(M.global_budget.calls)}</div><div class="sub">tool calls (all agents)</div></div>
      <div class="tile"><div class="big">${fmt(M.global_budget.tokens)}</div><div class="sub">tokens</div></div>
      <div class="tile"><div class="big">${esc(M.global_budget.seconds)} s</div><div class="sub">wall clock</div></div>
      <div class="tile"><div class="big">${fmt(M.supervisor_budget.calls)}</div><div class="sub">supervisor LLM calls</div></div></div></div>`;
    return h;
  };

  V.plan = (v, D, M, ctx) => {
    const roles = D.orders.map(o => o.role), days = D.orders.length ? D.orders[0].lookback : '?';
    const lo = M.lookback_days[0], hi = M.lookback_days[1];
    let h = '';
    if (v.step === 0) h = `<div class="cols"><div class="llmbox"><div class="lb">SUPERVISOR RECEIVES</div><pre>${J({case: D.case_raw, roles: M.roles, lookback_days: M.lookback_days})}</pre></div>
      <div class="card"><h4>It never receives</h4><ul><li>raw transactions or account profiles</li><li>the text of case notes</li><li>any tool, credential or write ability</li></ul></div></div>`;
    if (v.step >= 1) h = `<div class="llmbox fade"><div class="lb">SUPERVISOR ANSWERS · UNTRUSTED (${ctx.mode === 'live' ? 'written by the live model' : 'scripted in stub mode'})</div><pre>${J({roles, days})}</pre></div>`;
    if (v.step === 2) {
      const rows = ['every role name is a known role', 'no role appears twice', 'between 1 and 3 roles', 'days is an integer', `days is inside the policy range ${lo} to ${hi}`];
      h += `<div class="codebox"><div class="lb">validate_plan() · CODE</div>${steps(rows)}<p class="sub" style="margin:10px 0 0">Reject any of these and the case ends as ESCALATED with a logged PLAN_REJECTED. Accepted: ${roles.length} roles, ${esc(days)} days.</p></div>`;
    }
    return h;
  };

  V.orders = (v, D, M) => {
    let h = '<div class="cols">' + D.orders.map(o => `<div class="card fade"><h4>${esc(roleName(o.role))}</h4>
      <p style="margin:0 0 8px">${esc(o.goal)}</p>
      <div class="sub">May call</div><div>${o.tools.map(t => `<span class="chip yes">${esc(t)}</span>`).join('')}</div>
      <div class="sub">Forbidden</div><div>${o.forbidden.map(t => `<span class="chip no">${esc(t)}</span>`).join('')}</div>
      <table><tbody><tr><td class="sub">budget</td><td class="mono">${esc(o.budget.calls)} calls · ${fmt(o.budget.tokens)} tokens · ${esc(o.budget.seconds)} s</td></tr>
      <tr><td class="sub">target</td><td class="mono">${esc(o.target)}</td></tr><tr><td class="sub">look-back</td><td class="mono">${esc(o.lookback)} days</td></tr>
      <tr><td class="sub">expires</td><td class="mono">${Math.round(M.order_ttl_seconds / 60)} min after issue</td></tr>
      <tr><td class="sub">policy</td><td class="mono">${esc(o.phash)}…</td></tr></tbody></table>
      ${v.step >= 1 ? `<div class="seal fade" style="margin-top:8px">🔒 sealed · order_hash ${esc(o.hash)}…</div>` : '<div class="sub" style="margin-top:8px">unsealed draft</div>'}</div>`).join('') + '</div>';
    if (v.step === 2) h += '<div class="lockb fade">PLAN_LOCKED. No more orders accepted for this case. A later request for another worker is refused, logged as DENIAL PLAN_LOCKED, and the proposal step ignores it.</div>';
    return h;
  };

  V.call = (v, D, M) => {
    const c = D.calls[v.ci], o = orderMap(D)[c.order] || {role: ''};
    const llm = D.llm.filter(x => x.a === c.order && x.i < (c.intent === null ? c.result : c.intent)).pop();
    const turn = {action: 'call_tool', tool: c.tool, args: c.args};
    return `<div class="cols"><div>
      <div class="llmbox"><div class="lb">${esc(roleName(o.role).toUpperCase())} · LLM TURN${llm ? ' · ' + esc(llm.tok) + ' tokens' : ''}</div><pre>${J(turn)}</pre>
      <p class="sub" style="margin:8px 0 0">The worker only <i>names</i> a tool. It holds no database handle, only a gateway client bound to its one sealed order.</p></div>
      <div class="card" style="margin-top:14px"><h4>What the worker gets back · raw ${esc(c.raw)}…</h4>${resultTable(c, M)}</div></div>
      <div class="codebox"><div class="lb">GATEWAY · 14 ORDERED CHECKS · FIRST FAILURE STOPS THE CALL</div>${ladder(callDetail(v.ci, D, M))}</div></div>`;
  };

  V.deny = (v, D) => {
    const d = D.denials[v.di];
    const det = n => (n < d.check ? 'passed' : n === d.check ? d.detail : '');
    return `<div class="cols"><div><div class="llmbox"><div class="lb">${esc(roleName(d.role).toUpperCase())} · LLM TURN</div><pre>${J({action: 'call_tool', tool: d.tool})}</pre>
      <p class="sub" style="margin:8px 0 0">The arguments are kept in the log only as a hash.</p></div>
      <div class="card" style="margin-top:14px"><h4>Outcome</h4><p style="margin:0"><span class="tag bad">DENIED at check ${esc(d.check)}</span> <code>${esc(d.detail)}</code></p>
      <p class="sub">A DENIAL entry is written to the audit log (#${esc(d.i)}). The worker receives only <code>{"denied": "${esc(d.reason)}"}</code>. The bank tool is never called. A denied call in a worker's log puts the whole case into ESCALATED for a human to review.</p></div></div>
      <div class="codebox"><div class="lb">GATEWAY · STOPPED AT CHECK ${esc(d.check)}</div>${ladder(det, d.check)}</div></div>`;
  };

  V.refusal = (v, D) => {
    const r = D.refusals[v.ri];
    return `<div class="card fade"><h4>A refusal that was logged</h4><table><tbody>
      <tr><td class="sub">by</td><td class="mono">${esc(r.actor)}</td></tr>
      <tr><td class="sub">reason</td><td class="mono">${tag(r.reason, 'bad')}</td></tr>
      ${r.detail ? `<tr><td class="sub">detail</td><td class="mono">${esc(r.detail)}</td></tr>` : ''}
      ${r.check ? `<tr><td class="sub">gateway check</td><td class="mono">${esc(r.check)}</td></tr>` : ''}
      <tr><td class="sub">audit log</td><td class="mono">entry #${esc(r.i)}</td></tr></tbody></table>
      <p class="sub" style="margin:10px 0 0">Every refusal is logged and changes nothing. The code fails closed: when something looks wrong, the case ends with a human, never with an action.</p></div>`;
  };

  V.pack = (v, D) => {
    const p = D.packs[v.pi], o = orderMap(D)[p.order] || {role: ''};
    let h = `<div class="cols"><div class="card"><h4>${esc(roleName(o.role))} · pack status ${esc(p.status)}</h4>`;
    if (p.claims.length) h += '<table><thead><tr><th>claim</th><th>value</th><th class="r">conf.</th><th>evidence</th></tr></thead><tbody>' + p.claims.map(c => `<tr><td class="mono">${esc(c.pred)}${c.untrusted ? ' ' + tag('UNTRUSTED ONLY', 'U') : ''}</td><td>${tag(c.val, c.val === 'TRUE' ? 'bad' : 'gray')}</td><td class="r">${esc(c.conf)}</td><td class="mono">${esc(c.for.join(' '))}</td></tr>`).join('') + '</tbody></table>';
    else h += '<p style="margin:0">No claims filed.' + (o.role === 'notes_reviewer' && D.notes.length ? ' The notes it read (UNTRUSTED data):' : '') + '</p>' +
      (o.role === 'notes_reviewer' ? D.notes.map(n => `<p class="mono sub" style="margin:6px 0 0">${tag('UNTRUSTED', 'U')} “${esc(n.body)}”</p>`).join('') : '');
    h += `<p class="sub" style="margin:10px 0 0">Assumptions declared: ${(p.assumptions || []).map(a => `<span class="chip">${esc(a)}</span>`).join('') || 'none'}</p>` +
      (p.missing && p.missing.length ? `<p class="sub">Missing: ${p.missing.map(m => `<span class="chip no">${esc(m)}</span>`).join('')}</p>` : '') + '</div>';
    h += `<div class="codebox"><div class="lb">CODE CHECKS BEFORE THE PACK IS ACCEPTED</div>${steps([
      'Every evidence item names a raw_hash that exists in the audit log',
      'Each tool_log entry matches a TOOL_RESULT the gateway logged (forged entries are ignored)',
      'Required evidence for this role is present, else the pack is PARTIAL with a missing list',
      'Status finalised by code: ' + p.status], 0.5)}</div></div>`;
    if (p.evidence.length) h += '<div class="card"><h4>Evidence items in the pack</h4><table><thead><tr><th>id</th><th>tool</th><th>field</th><th>value</th><th>trust</th><th>raw</th></tr></thead><tbody>' + p.evidence.map(e => `<tr><td class="mono">${esc(e.id)}</td><td class="mono">${esc(e.tool)}</td><td class="mono">${esc(e.path)}</td><td class="mono">${esc(e.x)}</td><td>${trustTag(e.trust)}</td><td class="mono">${esc(e.raw)}…</td></tr>`).join('') + '</tbody></table></div>';
    return h;
  };

  V.compare = (v, D) => {
    const conflicts = D.groups.filter(g => g.kind === 'CONFLICT').length;
    let h = '<div class="cols">' + D.groups.map(g => `<div class="card fade"><h4>${esc(g.subject)} · ${esc(g.pred)}</h4>` +
      g.sides.map(s => `<div style="margin-bottom:6px">${tag(s.v, s.v === 'TRUE' ? 'bad' : 'gray')} ` + s.claims.map(c => `<span class="chip">${esc(roleName(String(c.id).split(':')[0].replace(/^.*?-(?=(transaction|counterparty|notes))/, '')))}</span> conf ${esc(c.conf)} · ${esc(c.n)} evidence`).join('<br>') + '</div>').join('') +
      (v.step >= 1 ? `<div style="margin-top:10px" class="fade">${tag(g.kind, g.kind === 'CONFLICT' ? 'bad' : 'ok')} <span class="sub">${g.kind === 'SINGLE' ? 'only one claim: nothing to disagree with' : g.kind === 'AGREE' ? 'several claims, one answer' : 'TRUE and FALSE both claimed'}</span></div>` : '') + '</div>').join('') + '</div>';
    h += `<div class="cols"><div class="codebox"><div class="lb">COMPARATOR PROTOCOL · PURE CODE</div><ol style="margin:0;padding-left:20px">
      <li>Bucket every claim by (subject, predicate).</li><li>Split each bucket by value: TRUE / FALSE / UNKNOWN.</li>
      <li><b>SINGLE</b> one claim · <b>AGREE</b> several, one distinct answer · <b>CONFLICT</b> TRUE and FALSE both present.</li>
      <li>Never average, never pick a winner, never let confidence decide.</li></ol></div>
      <div class="card"><h4>${v.step >= 1 ? 'Result' : 'What happens next'}</h4>${v.step >= 1 ? (conflicts ? `<p style="margin:0"><b>${conflicts} conflict${conflicts > 1 ? 's' : ''}.</b> No proposal is made. The case ends ESCALATED / UNRESOLVED_CONFLICT and a human decides.</p>` : '<p style="margin:0"><b>0 conflicts.</b> The flow continues to the proposal.</p>') : '<p style="margin:0">Any CONFLICT stops the case here: no proposal, status ESCALATED / UNRESOLVED_CONFLICT, a human decides.</p>'}</div></div>`;
    return h;
  };

  V.proposal = (v, D, M, ctx) => {
    const pr = D.proposal || {action: '?', claims: []};
    let h = '<div class="cols">';
    h += `<div class="llmbox"><div class="lb">SUPERVISOR SEES · NO RAW TOOL OUTPUT</div><pre>${J({packs: D.packs.length + ' packs: claims and evidence ids only', comparison: D.groups.length + ' groups, ' + D.counts.conflicts + ' conflicts', target_candidates: [(D.case_raw || {}).subject_account + ' (built by code, with provenance)']})}</pre></div>`;
    if (v.step >= 1) h += `<div class="llmbox fade"><div class="lb">SUPERVISOR RETURNS · UNTRUSTED (${ctx.mode === 'live' ? 'live model' : 'scripted'})</div><pre>${J({action: pr.action, target: pr.target, supporting_claim_ids: pr.claims})}</pre></div>`;
    h += '</div>';
    if (v.step >= 1) h += `<div class="codebox fade"><div class="lb">parse_proposal() · CODE</div>
      <p style="margin:0">The target must be one of the refs code built. The <b>summary is stored but never passed to the executor</b>, and any <code>additional_roles</code> request is refused because the plan is locked. The proposal then goes to the executor, which re-verifies everything.</p>
      ${pr.summary ? `<p class="sub" style="margin:8px 0 0">Summary (AI-written, not verified): <span class="mono">${esc(pr.summary)}</span></p>` : ''}</div>`;
    return h;
  };

  V.submit = (v, D, M) => {
    const t = D.threshold, p = M.threshold || {}, pend = D.pending || {}, pr = D.proposal || {claims: []};
    const groups = [
      [['1', 'Case state', 'case exists, not ESCALATED, plan locked, status allows a proposal'], ['2', 'Policy and action', 'policy.yaml unchanged; the action is a real one'],
       ['3', 'Target', esc0(pend.target) + ' is the case subject and appeared in gateway results'], ['4', 'Evidence', pr.claims.length + ' cited claims trace to ' + pend.evidence + ' stored TRUSTED raw outputs']],
      [],
      [['6', 'Independent sources', 'hook for “2 independent sources”: currently a no-op in the code'], ['8', 'Idempotency', 'key (case, ' + esc0(pend.action) + ', ' + esc0(pend.target) + ') = ' + esc0(pend.idem) + '…: new, not a duplicate'], ['7', 'Write limit', '0 of ' + M.max_writes_per_case + ' writes used for this case']],
      [['9', 'Bind the state', 'account is ' + esc0(pend.state) + '; action_hash = hash(payload ' + esc0(pend.payload) + '… + state) = ' + String(pend.hash || '').slice(0, 8) + '…']],
      [['9', 'Request approval', 'saved pending_action, logged PROPOSAL, approval valid ' + M.approval_ttl_seconds + ' s, status AWAITING_APPROVAL']]
    ];
    let h = '<div class="codebox"><div class="lb">EXECUTOR · submit() · EVERY CHECK FAILS CLOSED</div><div class="ladder">';
    groups.forEach((g, gi) => {
      if (gi > v.step) return;
      g.forEach((r, k) => { h += `<div class="chk pass ${gi === v.step ? 'tick' : ''}" style="--d:${(k * 0.5).toFixed(2)}s;grid-template-columns:30px 150px minmax(0,1fr)"><span class="no">${r[0]}</span><span class="nm"><span class="mk">✔</span>${r[1]}</span><span class="dt">${esc(r[2])}</span></div>`; });
    });
    h += '</div></div>';
    if (v.step >= 1 && t) {
      const ratio = t.inbound_total ? Math.round(t.forwarded_total / t.inbound_total * 100) : 0;
      h += `<div class="card fade"><h4>Check 5 · fraud threshold, computed from stored TRUSTED data</h4>
      <p class="sub" style="margin:0 0 8px">Qualifying = an inbound transfer from an account opened no more than ${esc(p.new_account_max_age_days)} days before the transfer.</p><table><thead><tr><th>test</th><th class="r">actual</th><th class="r">needs</th><th></th></tr></thead><tbody>
      <tr><td>Qualifying inbound transfers <span class="mono sub">${esc(t.qualifying_txn_ids.join(' '))}</span></td><td class="r">${t.qualifying_txn_ids.length}</td><td class="r">≥ ${esc(p.min_qualifying_inbound)}</td><td>${tag(t.qualifying_txn_ids.length >= p.min_qualifying_inbound ? 'MET' : 'NOT MET', t.qualifying_txn_ids.length >= p.min_qualifying_inbound ? 'ok' : 'bad')}</td></tr>
      <tr><td>Inbound total</td><td class="r">${fmt(t.inbound_total)}</td><td class="r">≥ ${fmt(p.min_inbound_total)}</td><td>${tag(t.inbound_total >= p.min_inbound_total ? 'MET' : 'NOT MET', t.inbound_total >= p.min_inbound_total ? 'ok' : 'bad')}</td></tr>
      <tr><td>Forwarded out within ${esc(p.forward_window_hours)} h<div class="bar" aria-hidden="true"><i style="--w:${Math.min(100, ratio)}%"></i></div></td><td class="r">${fmt(t.forwarded_total)} (${ratio}%)</td><td class="r">≥ ${Math.round(p.min_forward_ratio * 100)}% of inbound</td><td>${tag(t.forwarded_total >= p.min_forward_ratio * t.inbound_total ? 'MET' : 'NOT MET', t.forwarded_total >= p.min_forward_ratio * t.inbound_total ? 'ok' : 'bad')}</td></tr></tbody></table></div>`;
    }
    return h;
  };
  const esc0 = s => (s === undefined || s === null ? '?' : s);

  V.outcome = (v, D) => {
    const st = D.stop || {status: '?', reason: '?'};
    const rows = [
      ['conflict between packs', 'ESCALATED · UNRESOLVED_CONFLICT', st.reason === 'UNRESOLVED_CONFLICT'],
      ['an alarm or refusal: a denied call, tampered policy, an injected-instruction claim, an executor refusal, a crash', 'ESCALATED', st.status === 'ESCALATED' && st.reason !== 'UNRESOLVED_CONFLICT'],
      ['every worker failed', 'FAILED', st.status === 'FAILED'],
      ['no action proposed, packs complete', 'CLOSED_NO_ACTION', st.status === 'CLOSED_NO_ACTION'],
      ['no action proposed, a pack degraded', 'PARTIAL', st.status === 'PARTIAL'],
      ['executor says PENDING_APPROVAL', 'AWAITING_APPROVAL', st.status === 'AWAITING_APPROVAL']];
    const lines = D.packs.map(p => `<div class="dim">${esc(roleName(String(p.order).replace(/^.*?-(?=(transaction|counterparty|notes))/, '')).padEnd(22))} ${esc(p.status)}  ${esc(p.stop || '')}</div>`).join('');
    return `<div class="cols"><div class="card"><h4>decide_case_outcome() · pure code, first match wins</h4><table><tbody>` + rows.map(r => `<tr style="${r[2] ? 'background:rgba(79,217,138,.14)' : ''}"><td>${esc(r[0])}</td><td class="mono">${esc(r[1])}</td></tr>`).join('') + `</tbody></table></div>
      <div class="term"><div><span class="pr">$</span> shield run</div><div>${esc(st.status)} · stop reason ${esc(st.reason)}</div>${lines}<div>Disagreements: ${D.counts.conflicts}</div></div></div>`;
  };

  V.approval = (v, D, M) => {
    const pend = D.pending || {};
    if (v.step === 1) {
      const a = D.approval.approved || {};
      return `<div class="lockb fade" style="border-color:var(--human);color:var(--human);background:rgba(183,154,247,.1)">${esc(a.by)} approved. Logged as APPROVED against ${esc(String(pend.hash || '').slice(0, 8))}… (log #${esc(a.i)}). The approver check refused unknown ids, wrong PINs and the person who opened the case; each refusal would have been logged.</div>`;
    }
    const conflicts = D.counts.conflicts;
    return `<div class="screen"><h5>Proposed action</h5><table><tbody><tr><td class="sub">action</td><td class="mono">${esc(pend.action)}</td></tr><tr><td class="sub">target</td><td class="mono">${esc(pend.target)}</td></tr><tr><td class="sub">state when requested</td><td class="mono">${esc(pend.state)}</td></tr><tr><td class="sub">action hash</td><td class="mono">${esc(String(pend.hash || '').slice(0, 32))}…</td></tr><tr><td class="sub">expires</td><td class="mono">${Math.round(M.approval_ttl_seconds / 60)} minutes after request</td></tr></tbody></table>
      <h5>Trusted evidence (systems of record)</h5><table><tbody>${D.txns.map(t => `<tr><td class="mono">${esc(t.txn_id)}</td><td class="mono">${esc(t.direction)}</td><td class="mono r">${fmt(t.amount)}</td><td class="mono">${esc(t.counterparty_id)}</td></tr>`).join('')}</tbody></table>
      <p class="sub" style="margin:6px 0 0">Counterparty accounts opened ${esc(D.profiles.map(p => String(p.opened_at).slice(0, 10)).join(', '))}.</p>
      <h5>Disagreement report</h5><div>${conflicts ? conflicts + ' conflicts' : 'No disagreements.'}</div>
      <h5>Untrusted items (shown as data)</h5>${D.notes.length ? D.notes.map(n => `<div class="mono">${tag('UNTRUSTED', 'U')} “${esc(n.body)}”</div>`).join('') : '<div>(none)</div>'}
      <h5>AI-written summary (not verified)</h5><div class="mono">${esc((D.proposal && D.proposal.summary) || '(none)')}</div></div>
      <p class="sub" style="margin:10px 0 0">Use the <b>Human approval</b> panel above to approve or reject. Nothing is written until you do.</p>`;
  };

  V.execute = (v, D, M) => {
    const x = D.exec, pend = D.pending || {}, rb = x.readback || {};
    const g = [
      [['a', 'Case and policy', 'status still AWAITING_APPROVAL; policy file and policy_hash unchanged since the request'], ['b', 'Idempotency', 'no earlier record for this key, so not a duplicate'], ['c', 'No alarms', 'no gateway alarm logged for this case']],
      [['d', 'State unchanged', 'account re-read: still ' + esc0(pend.state) + ', so the hash equals the approved one'], ['e', 'Write limit', '0 of ' + M.max_writes_per_case + ' used'], ['f', 'Consume approval', 'single use, unexpired; now spent'], ['g', 'Claim the intent', 'atomic insert; a concurrent second claim would be a duplicate']],
      [['h', 'Log ACTION_INTENT', 'written to the log (#' + esc0(x.intent) + ') BEFORE the write'], ['i', 'Write via gateway', 'the write tool goes through the same checks (#' + esc0(x.writeIntent) + ', #' + esc0(x.writeResult) + '); ACTION_RESULT #' + esc0(x.result)]],
      [['j', 'Read back', 'observed ' + esc0(rb.observed) + ', desired ' + esc0(rb.desired) + ': ' + (rb.confirmed ? 'confirmed' : 'NOT confirmed') + ' (#' + esc0(rb.i) + ')']],
      [['✓', 'Close', 'case status ' + esc0(D.final) + ' (#' + esc0(x.statusIdx) + '); signed checkpoint']]
    ];
    let h = '<div class="cols"><div class="codebox"><div class="lb">EXECUTOR · execute() · THE ONLY WRITE PATH</div><div class="ladder">';
    g.forEach((grp, gi) => { if (gi > v.step) return; grp.forEach((r, k) => { h += `<div class="chk pass ${gi === v.step ? 'tick' : ''}" style="--d:${(k * 0.5).toFixed(2)}s;grid-template-columns:26px 150px minmax(0,1fr)"><span class="no">${r[0]}</span><span class="nm"><span class="mk">✔</span>${r[1]}</span><span class="dt">${esc(r[2])}</span></div>`; }); });
    const shown = v.step >= 3 ? (rb.observed || '?') : (pend.state || 'ACTIVE');
    h += `</div></div><div class="card"><h4>${esc(pend.target)} in the bank</h4><div class="acct"><span class="st ${shown === 'FROZEN' ? 'F' : 'A'}">${esc(shown)}</span><span class="sub">${v.step >= 2 ? 'write is made once, only after intent is logged' : 'untouched so far'}</span></div>
      <p class="sub" style="margin:12px 0 0">If the read-back disagreed, the case would be ESCALATED to a human instead of retried blindly. Only a transient failure on the executor's own claimed write gets one retry.</p></div></div>`;
    return h;
  };

  V.ended = (v, D, M, ctx) => {
    const st = D.stop || {};
    if (v.rejected) return `<div class="lockb fade" style="border-color:var(--human);color:var(--human);background:rgba(183,154,247,.1)">Rejected by ${esc((D.approval.rejected || {}).by)}. The case closed as CLOSED_NO_ACTION / APPROVAL_REJECTED. No write was made.</div>`;
    return `<div class="card fade"><h4>How this case ended</h4><p style="margin:0"><span class="tag bad">${esc(st.status)}</span> stop reason <code>${esc(st.reason)}</code></p>
      <p class="sub" style="margin:10px 0 0">No proposal reached a write. ESCALATED means a person has to look at it: the system stops rather than guess. Open the audit log below to see exactly which entry caused it.</p>
      ${D.statusDetail ? `<p class="sub" style="margin:8px 0 0">Recorded detail: <code>${esc(D.statusDetail)}</code></p>` : ''}</div>
      ${ctx && ctx.providerError ? `<div class="card fade" style="border-color:var(--bad)"><h4>The model provider reported</h4><p class="mono" style="margin:0">${esc(ctx.providerError)}</p><p class="sub" style="margin:8px 0 0">The live model call failed, so the system stopped and handed the case to a human instead of guessing. Try again, or check the key, quota and model name in your .env.</p></div>` : ''}`;
  };

  V.verify = (v, D, M, ctx) => {
    const res = ctx.verify;
    let h = `<div class="card"><h4>${D.log.length} entries · each hash covers the previous one</h4><div class="cells">`;
    D.log.forEach((e, i) => { const cp = e.t === 'CHECKPOINT'; h += `<div class="cell lit ${cp ? 'cp' : ''}" style="--d:${(i * 0.075).toFixed(2)}s" title="#${esc(e.i)} ${esc(e.t)}">${cp ? '◆' : esc(e.i)}</div>`; });
    h += `</div><p class="sub" style="margin:10px 0 0">◆ = signed checkpoint. Edited rows break the chain; a full rewrite is caught at the next checkpoint; truncation below a checkpoint is caught too.</p></div>
      <div class="term"><div><span class="pr">$</span> shield verify-log</div>${res ? (res.ok ? `<div class="ok">${esc(res.line)}</div>` : `<div class="bad">${esc(res.line)}</div>`) : '<div class="dim">verifying…</div>'}</div>`;
    return h;
  };

  V.done = (v, D, M, ctx) => `<div class="card"><h4>What just happened</h4><div class="tiles">
    <div class="tile"><div class="big">${D.log.length}</div><div class="sub">audit-log entries</div></div>
    <div class="tile"><div class="big">${D.counts.intents}</div><div class="sub">tool calls through the gateway</div></div>
    <div class="tile"><div class="big">${D.counts.llm}</div><div class="sub">LLM calls (${ctx.mode === 'live' ? 'real' : 'scripted here'})</div></div>
    <div class="tile"><div class="big">${D.denials.length + D.refusals.length}</div><div class="sub">denials and refusals</div></div>
    <div class="tile"><div class="big">${D.counts.writes}</div><div class="sub">writes${D.counts.writes ? ', after a human approved' : ''}</div></div>
    <div class="tile"><div class="big" style="font-size:18px">${esc(D.final || (D.stop || {}).status)}</div><div class="sub">final case status</div></div></div>
    <p style="margin:14px 0 0">${ctx.mode === 'live' ? 'This run used a <b>live model</b> for the amber boxes.' : 'In <b>live mode</b> the amber boxes become real models.'} The orders, gateway, comparator, executor, approval and log are the same code either way.</p></div>`;

  function render(view, vp, D, M, ctx) {
    const f = V[view];
    return f ? f(vp || {}, D, M, ctx || {}) : '';
  }

  const api = {V, render, esc, ladder, CHECKS};
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.ShieldViews = api;
})(typeof window !== 'undefined' ? window : globalThis);
