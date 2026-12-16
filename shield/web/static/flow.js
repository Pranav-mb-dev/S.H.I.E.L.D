/* S.H.I.E.L.D. web walkthrough: turns the audit-log events of a real run into steps.
 *
 * Pure functions, no DOM: derive(events, meta) collects what the views show, and
 * buildBeats(events, ctx) lists the steps. buildBeats is prefix-stable: the steps built from the
 * first n events are the first steps built from any longer list, so a live run can grow
 * without the steps already shown changing. */
(function (root) {
  'use strict';

  const NODES = [
    {id: 'cli', n: 'You / CLI', s: 'human', z: 'human'},
    {id: 'orc', n: 'Glue code', s: 'run_case · shield/run.py', z: 'code'},
    {id: 'sup', n: 'Supervisor', s: 'LLM · untrusted', z: 'llm'},
    {id: 'wrk', n: 'Workers ×3', s: 'LLM · untrusted', z: 'llm'},
    {id: 'gw', n: 'Policy gateway', s: 'code · 14 checks', z: 'code'},
    {id: 'bank', n: 'Mock bank', s: 'bank.db · systems of record', z: 'sys'},
    {id: 'cmp', n: 'Comparator', s: 'code', z: 'code'},
    {id: 'exe', n: 'Executor + approval gate', s: 'code · only writer', z: 'code'},
    {id: 'log', n: 'Audit log', s: 'code · hash chain', z: 'code'}
  ];

  const STAGES = [
    {t: 'Case intake', w: 'The glue code (run_case) loads the case through the gateway. No agent is involved.', r: 'docs/architecture.md data flow steps 1–2 · shield/run.py run_case'},
    {t: 'The supervisor plans', w: 'The LLM picks which workers and how far back. That is all it decides.', r: 'PRD §10.1 · data flow step 3 · agents/supervisor.py, core/orders.py validate_plan'},
    {t: 'Work orders are issued and locked', w: 'Code writes the orders from templates and seals them with a hash.', r: 'PRD §10.1 (3) · data flow step 3 · core/orders.py build_orders, OrderRegistry'},
    {t: 'Workers act only through the gateway', w: 'Every tool call passes 14 ordered checks. Any failure ends the call.', r: 'PRD §10.2, §10.3 · data flow step 4 · agents/worker.py, core/gateway.py'},
    {t: 'Workers return evidence packs', w: 'Claims must point at real, logged tool results.', r: 'PRD §11.2 · data flow step 4 · core/packs.py'},
    {t: 'The comparator weighs the packs', w: 'Pure code. It shows disagreement; it never averages or picks a winner.', r: 'PRD §9.7, §10.5 · data flow step 5 · core/compare.py'},
    {t: 'The supervisor proposes an action', w: 'It sees summaries only, and picks the target from a list code built.', r: 'PRD §10.1 (4) · data flow step 6 · agents/supervisor.py, core/proposals.py, core/targets.py'},
    {t: 'The executor re-checks everything', w: 'It trusts nothing the supervisor said. It recomputes the fraud threshold itself.', r: 'PRD §10.6 steps 1–9 · data flow step 6 · core/executor.py submit()'},
    {t: 'Case outcome decided', w: 'Code maps the results to a status. Anything odd ends with a human.', r: 'PRD §10.7 · data flow step 7 · core/outcome.py, core/report.py'},
    {t: 'A human approves', w: 'Approval is bound to the exact action and the account state at that moment.', r: 'PRD §9.8 · shield approve · core/approval.py, approval_screen.py'},
    {t: 'The only write: freeze and read back', w: 'Log first, write once, then read the account back to confirm.', r: 'PRD §10.6 steps 10–12 · core/executor.py execute()'},
    {t: 'Verify the log', w: 'Walk the hash chain and the signed checkpoints.', r: 'PRD §9.2 · shield verify-log · core/audit_log.py, core/checkpoint.py'}
  ];

  const short = h => (typeof h === 'string' ? h.slice(0, 8) : h);
  const roleOf = id => String(id || '').replace(/^.*?-(transaction_analyst|counterparty_analyst|notes_reviewer)$/, '$1');

  function summarise(e) {
    const p = e.payload || {}, t = e.t;
    try {
      switch (t) {
        case 'TOOL_CALL_INTENT': return p.tool + '(' + Object.entries(p.args || {}).map(([k, v]) => k + '=' + v).join(', ') + ')';
        case 'TOOL_RESULT': return p.tool + ' → raw ' + short(p.raw_hash);
        case 'LLM_CALL': return p.tokens + ' tokens';
        case 'ORDER': return p.order_id + ' sealed ' + short(p.order_hash);
        case 'PLAN_LOCKED': return 'plan locked, no new orders';
        case 'CASE_STATUS': return p.status;
        case 'PACK': return p.pack.order_id + ': ' + p.pack.status + ', ' + p.pack.claims.length + ' claims';
        case 'COMPARISON': return p.groups.length + ' groups, ' + p.groups.filter(g => g.kind === 'CONFLICT').length + ' conflicts';
        case 'PROPOSAL': return p.action_hash ? p.action + ' (hash ' + short(p.action_hash) + ')' : (p.proposal ? p.proposal.action : '') ;
        case 'APPROVAL_REQUESTED': return 'valid ' + p.ttl_seconds + ' s, bound to ' + short(p.action_hash);
        case 'STOP': return p.status + ' / ' + p.stop_reason;
        case 'CHECKPOINT': return 'signed checkpoint (' + p.reason + ')';
        case 'APPROVED': return 'by ' + e.a + ', hash ' + short(p.action_hash);
        case 'REJECTED': return (e.a === 'system' ? 'cancelled' : 'by ' + e.a) + (p.reason ? ' (' + p.reason + ')' : '');
        case 'ACTION_INTENT': return p.action + ' ' + p.target + ' (before the write)';
        case 'ACTION_RESULT': return p.outcome;
        case 'READBACK': return 'observed ' + p.observed + ', desired ' + p.desired + ', confirmed=' + p.confirmed;
        case 'DENIAL': return (p.check ? 'check ' + p.check + ': ' : '') + (p.reason || p.stop_reason || '') + (p.detail ? ' · ' + p.detail : '');
        case 'POLICY_TAMPERED': return 'policy file changed';
        case 'TOOL_RETRY': return p.tool + ' retry ' + p.attempt + ' after ' + p.after;
        default: return '';
      }
    } catch (err) { return ''; }
  }

  function derive(events, M) {
    const tools = (M && M.tools) || {};
    const D = {
      case_raw: null, orders: [], calls: [], llm: [], packs: [], groups: [], denials: [], refusals: [],
      proposal: null, pending: null, threshold: null, tpol: M && M.threshold, approval: {}, exec: {},
      stop: null, final: null, log: [], txns: [], profiles: [], notes: [], policy: null, checkpoints: [],
      execResults: [], counts: {intents: 0, llm: 0, conflicts: 0, writes: 0}
    };
    const intents = new Map();
    for (const e of events) {
      const p = e.payload || {};
      D.log.push({i: e.i, t: e.t, a: e.a, h: short(e.h), p: short(e.p), s: summarise(e)});
      if (!D.policy && e.ph) D.policy = short(e.ph);
      switch (e.t) {
        case 'TOOL_CALL_INTENT':
          D.counts.intents++;
          intents.set(p.args_hash + '|' + p.order_id, e);
          if (!p.order_id && tools[p.tool] && tools[p.tool].tier === 'WRITE') D.exec.writeIntent = e.i;
          break;
        case 'TOOL_RESULT': {
          const raw = e.raw;
          if (p.tool === 'get_case' && !D.case_raw) D.case_raw = raw;
          if (p.order_id) {
            const it = intents.get(p.args_hash + '|' + p.order_id);
            D.calls.push({order: p.order_id, tool: p.tool, args: it ? it.payload.args : {}, intent: it ? it.i : null,
                          result: e.i, raw: short(p.raw_hash), out: raw});
            if (raw && raw.transactions && !D.txns.length) D.txns = raw.transactions;
            if (raw && raw.opened_at) D.profiles.push(raw);
            if (raw && raw.notes) D.notes = D.notes.concat(raw.notes);
          } else {
            D.execResults.push({i: e.i, tool: p.tool, out: raw});
            if (tools[p.tool] && tools[p.tool].tier === 'WRITE') D.exec.writeResult = e.i;
          }
          break;
        }
        case 'LLM_CALL': D.counts.llm++; D.llm.push({i: e.i, a: p.actor, tok: p.tokens}); break;
        case 'ORDER':
          D.orders.push({id: p.order_id, role: p.worker_role, goal: p.goal,
                         tools: (p.allowed_tools || []).map(g => g.name), forbidden: p.forbidden_actions || [],
                         budget: p.budget, hash: short(p.order_hash), phash: short(p.policy_hash),
                         lookback: p.lookback_days, target: p.target_account, stops: p.stop_conditions, i: e.i});
          break;
        case 'DENIAL':
          if (p.order_id && p.check !== undefined) {
            D.denials.push({i: e.i, order: p.order_id, role: roleOf(p.order_id), tool: p.tool, check: p.check,
                            reason: p.stop_reason, detail: p.detail});
          } else {
            D.refusals.push({i: e.i, actor: e.a, reason: p.reason || p.stop_reason || 'DENIED', stop: p.stop_reason,
                             detail: p.detail || '', check: p.check, tool: p.tool, role: p.role});
          }
          break;
        case 'PACK': {
          const k = p.pack;
          D.packs.push({order: k.order_id, status: k.status, stop: k.stop_reason, assumptions: k.assumptions || [],
                        missing: k.missing || [],
                        claims: (k.claims || []).map(c => ({id: c.claim_id, pred: c.predicate, val: c.value, conf: c.confidence,
                                                            for: c.evidence_for, untrusted: !!c.untrusted_only})),
                        evidence: (k.evidence_items || []).map(i => ({id: i.item_id, tool: i.source_tool, path: i.field_path,
                                                                      trust: i.trust, x: i.excerpt, raw: short(i.raw_hash)})),
                        tool_log: (k.tool_log || []).map(t => ({tool: t.tool, dec: t.decision}))});
          break;
        }
        case 'COMPARISON':
          D.groups = (p.groups || []).map(g => ({subject: g.subject, pred: g.predicate, kind: g.kind,
                                                 sides: g.sides.map(s => ({v: s.value, claims: s.claims.map(c => ({id: c.claim_id, conf: c.confidence, n: (c.evidence || []).length}))}))}));
          D.counts.conflicts = D.groups.filter(g => g.kind === 'CONFLICT').length;
          break;
        case 'PROPOSAL':
          if (e.a === 'supervisor') {
            const pr = p.proposal || {};
            D.proposal = {action: pr.action, claims: pr.supporting_claim_ids || [], i: e.i, target: pr.target && pr.target.value, summary: e.summary};
          } else if (p.action_hash) {
            D.pending = {action: p.action, hash: p.action_hash, payload: short(p.payload_hash), state: p.state_at_request,
                         idem: short(p.idem_key), target: p.target, evidence: (p.evidence_hashes || []).length, i: e.i};
            D.threshold = e.threshold || null;
          }
          break;
        case 'APPROVAL_REQUESTED': D.approval.requested = {i: e.i, ttl: p.ttl_seconds}; break;
        case 'APPROVED': D.approval.approved = {i: e.i, by: e.a}; break;
        case 'REJECTED': if (e.a !== 'system') D.approval.rejected = {i: e.i, by: e.a}; break;
        case 'ACTION_INTENT': D.exec.intent = e.i; break;
        case 'ACTION_RESULT': D.exec.result = e.i; D.exec.outcome = p.outcome; D.counts.writes++; break;
        case 'READBACK': D.exec.readback = {i: e.i, observed: p.observed, desired: p.desired, confirmed: p.confirmed}; break;
        case 'CASE_STATUS': D.final = p.status; D.exec.statusIdx = e.i; D.statusDetail = p.detail || D.statusDetail || ''; break;
        case 'STOP': D.stop = {i: e.i, status: p.status, reason: p.stop_reason}; break;
        case 'CHECKPOINT': D.checkpoints.push({i: e.i, reason: p.reason}); break;
        default: break;
      }
    }
    return D;
  }

  function buildBeats(events, ctx) {
    ctx = ctx || {};
    const live = ctx.mode === 'live';
    const model = live ? 'a live model writes this answer' : 'in stub mode this answer is scripted';
    const caseId = ctx.case || 'the case';
    const beats = [];
    let lastStage = 0;
    const B = (s, cap, from, to, label, log, view, vp, dur) => {
      lastStage = s;
      beats.push({s, cap, from, to, label, log, view, vp: vp || {}, dur: dur || 3600});
    };
    const S = {nCalls: 0, nPacks: 0, nDen: 0, nRef: 0, orders: [], supLlm: null, planSeen: false, locked: false,
               supProp: null, execState: null, execLast: null, stopSeen: null, outcomeDone: false,
               approvedIdx: null, intent: null, endedDone: false};
    const intents = new Map();

    const outcome = (idx) => {
      S.outcomeDone = true;
      const st = S.stopSeen;
      B(8, '`shield run` ends here. Code maps what happened to a case status and writes a signed checkpoint.', 'exe', 'log', 'STOP + checkpoint', idx, 'outcome', {}, 3600);
      if (st.status === 'AWAITING_APPROVAL') {
        B(9, 'The approval screen shows only trusted evidence as fact. The AI summary is labelled unverified. A human decides; nothing is written until then.', 'exe', 'cli', 'approval screen', idx, 'approval', {step: 0}, 3600);
      } else if (!S.endedDone) {
        S.endedDone = true;
        B(8, 'The case ended as ' + st.status + ' (' + st.reason + '). No write was made.', 'exe', 'cli', st.status, idx, 'ended', {}, 4200);
      }
    };

    for (const e of events) {
      const p = e.payload || {};
      switch (e.t) {
        case 'CHECKPOINT':
          if (p.reason === 'GENESIS') {
            B(0, 'You submit the case with shield run. run_case refuses a second run of the same case, then loads the case through the gateway, never from an agent.', 'cli', 'orc', 'run ' + caseId, e.i, 'intake', {step: 0});
          } else if (p.reason === 'STOP' && S.stopSeen && !S.outcomeDone) {
            outcome(e.i);
          } else if (p.reason === 'CONFIRMED') {
            B(10, 'The case is COMPLETE and a signed checkpoint is written.', 'exe', 'log', 'COMPLETE', e.i, 'execute', {step: 4});
          }
          break;
        case 'TOOL_CALL_INTENT':
          intents.set(p.args_hash + '|' + p.order_id, e);
          break;
        case 'TOOL_RESULT':
          if (p.order_id) {
            const ci = S.nCalls++;
            const caps = {
              query_transactions: 'A worker asks for transactions of the case subject through the gateway.',
              get_account_profile: 'A worker asks for an account profile. If the account is not the order\'s target, check 5 accepts it only as a TRUSTED lead from an earlier result of this same order.',
              read_case_notes: 'The notes reviewer may only read case notes. The note text comes back labelled UNTRUSTED.'
            };
            B(3, (caps[p.tool] || 'A worker calls ' + p.tool + ' through the gateway.'), 'wrk', 'gw', p.tool, e.i, 'call', {ci}, 5400);
          } else if (p.tool === 'get_case' && S.orders.length === 0) {
            B(0, 'run_case calls get_case through the gateway, using the gateway\'s trusted caller identity named "executor" (docs/architecture.md, data flow step 2). It gets the same 14 checks as any call. Only fields the policy labels TRUSTED are kept.', 'orc', 'gw', 'get_case', e.i, 'intake', {step: 1});
            B(0, 'The case is imported and a budget ledger opens. Every call and token from here on is charged to it.', 'gw', 'orc', 'trusted case', e.i, 'intake', {step: 2});
          } else {
            S.execLast = e.i;
          }
          break;
        case 'LLM_CALL':
          if (p.actor === 'supervisor') {
            S.supLlm = e.i;
            if (!S.planSeen) {
              S.planSeen = true;
              B(1, 'The supervisor LLM receives only the trusted case fields and a menu of roles. It sees no bank data at all.', 'orc', 'sup', 'case + role menu', e.i, 'plan', {step: 0});
            }
          }
          break;
        case 'ORDER': S.orders.push(e.i); break;
        case 'PLAN_LOCKED': {
          S.locked = true;
          const last = S.orders[S.orders.length - 1];
          B(1, 'It answers with a plan: which workers, and how many days of history (' + model + ').', 'sup', 'wrk', 'plan JSON', S.supLlm, 'plan', {step: 1});
          B(1, 'Code validates the plan field by field. The supervisor\'s answer is a suggestion, never an instruction.', 'sup', 'wrk', 'validated plan', S.supLlm, 'plan', {step: 2}, 4200);
          B(2, 'Code, not the LLM, turns each chosen role into a work order from fixed templates and policy.yaml.', 'sup', 'wrk', S.orders.length + ' sealed orders', S.supLlm, 'orders', {step: 0});
          B(2, 'Each order is sealed with a SHA-256 hash and written to the audit log. Change one field later and the hash no longer matches.', 'sup', 'log', 'ORDER ×' + S.orders.length, last, 'orders', {step: 1});
          B(2, 'The plan is locked. From now on any request for an extra worker is refused and logged.', 'sup', 'log', 'PLAN_LOCKED', e.i, 'orders', {step: 2});
          break;
        }
        case 'DENIAL': {
          if (p.order_id && p.check !== undefined) {
            const di = S.nDen++;
            B(3, 'The gateway refused a worker\'s call at check ' + p.check + ' (' + (p.detail || p.stop_reason) + '). The tool was never run. A denied call is an alarm: the case will end ESCALATED.', 'wrk', 'gw', 'denied call', e.i, 'deny', {di}, 4800);
          } else {
            const ri = S.nRef++;
            const stage = p.reason === 'PLAN_REJECTED' ? 1 : (String(e.a).startsWith('APR') || String(e.a).startsWith('INV') ? 9 : lastStage);
            const who = e.a === 'executor' ? 'The executor' : (e.a === 'supervisor' ? 'The locked plan' : 'The system');
            B(stage, who + ' refused something: ' + (p.reason || p.stop_reason || 'DENIED') + '. A DENIAL entry was written to the audit log and nothing was changed.', e.a === 'executor' ? 'exe' : 'sup', 'log', 'DENIAL', e.i, 'refusal', {ri}, 4200);
          }
          break;
        }
        case 'PACK': {
          const pi = S.nPacks++;
          B(4, 'A worker finishes and submits an evidence pack. Code checks every claim against the audit log before accepting it.', 'wrk', 'cmp', 'evidence pack', e.i, 'pack', {pi}, 4800);
          break;
        }
        case 'COMPARISON': {
          const conflicts = (p.groups || []).filter(g => g.kind === 'CONFLICT').length;
          B(5, 'The comparator groups every claim by subject and predicate.', 'cmp', 'cmp', 'group claims', e.i, 'compare', {step: 0});
          if (conflicts) B(5, 'Conflict: workers disagree about the same claim. The comparator never picks a winner, so there is no proposal and a human decides.', 'cmp', 'cli', 'CONFLICT', e.i, 'compare', {step: 1});
          else B(5, 'Each group is classified. Nothing disagrees, so the packs and the report go to the supervisor.', 'cmp', 'sup', 'packs + report', e.i, 'compare', {step: 1});
          break;
        }
        case 'PROPOSAL':
          if (e.a === 'supervisor') {
            S.supProp = e.i;
            const act = (p.proposal || {}).action;
            B(6, 'The supervisor sees the claims, the comparison and a list of candidate targets. It does not see raw tool output.', 'sup', 'sup', 'draft proposal', S.supLlm === null ? e.i : e.i - 1, 'proposal', {step: 0});
            B(6, act === 'NONE' ? 'It proposes no action. The case will close with nothing written.' : 'It proposes ' + act + '. The glue code parses the proposal into a typed Proposal and checks that the target came from its own candidate list. Then the proposal goes to the Executor.', 'sup', 'exe', 'proposal', e.i, 'proposal', {step: 1});
          } else if (p.action_hash) {
            const stateIdx = S.execLast === null ? e.i : S.execLast;
            const lg = S.supProp === null ? e.i : S.supProp;
            B(7, 'The Executor receives the proposal and re-verifies everything itself. Checks 1 to 4: the case is in a state that allows a proposal, the policy file is unchanged, the target is the case subject, and every cited claim traces to logged TRUSTED evidence.', 'exe', 'exe', 'submit(proposal)', lg, 'submit', {step: 0});
            if (e.threshold) B(7, 'Check 5: the executor recomputes the fraud threshold itself, from the stored raw data. It does not take the LLM\'s word for it.', 'exe', 'log', 'threshold', lg, 'submit', {step: 1}, 5000);
            B(7, 'Checks 6, 8 and 7: independent-source hook, idempotency key, and the write limit.', 'exe', 'exe', 'idempotency', lg, 'submit', {step: 2});
            B(7, 'Check 9: the executor reads the live account state and binds it into the action hash. A later change to the account will invalidate the approval.', 'exe', 'bank', 'account status', stateIdx, 'submit', {step: 3});
          }
          break;
        case 'APPROVAL_REQUESTED':
          B(7, 'An approval request is created, valid for ' + p.ttl_seconds + ' seconds, and the case waits for a human. Nothing has been written to the bank yet.', 'exe', 'log', 'approval request', e.i, 'submit', {step: 4});
          break;
        case 'STOP': S.stopSeen = {status: p.status, reason: p.stop_reason, i: e.i}; break;
        case 'APPROVED':
          S.approvedIdx = e.i;
          B(9, 'The human approved. The decision is recorded against the exact action hash.', 'cli', 'log', 'APPROVED', e.i, 'approval', {step: 1});
          break;
        case 'REJECTED':
          if (e.a !== 'system') {
            B(9, 'The human rejected the action. The case closes with no action and nothing is written.', 'cli', 'log', 'REJECTED', e.i, 'ended', {rejected: true}, 4200);
          }
          break;
        case 'ACTION_INTENT':
          S.intent = e.i;
          B(10, 'Executor re-checks: status, policy, idempotency, no gateway alarms.', 'exe', 'exe', 'pre-write checks', S.approvedIdx === null ? e.i : S.approvedIdx, 'execute', {step: 0});
          B(10, 'It re-reads the account. The state must still produce the approved hash. Then the approval is consumed: single use, unexpired. The intent is logged before any write.', 'exe', 'bank', 'account status', e.i, 'execute', {step: 1});
          break;
        case 'ACTION_RESULT':
          B(10, 'The intent was logged first. Only then did the executor call the write tool through the gateway, the same checks as any call.', 'exe', 'gw', 'write', e.i, 'execute', {step: 2}, 4200);
          break;
        case 'READBACK':
          B(10, p.confirmed ? 'It reads the account back: observed ' + p.observed + ' equals desired ' + p.desired + ', so the write is confirmed.' : 'It reads the account back: observed ' + p.observed + ' but desired ' + p.desired + '. The write is NOT confirmed, so the case goes to a human.', 'bank', 'exe', 'read-back', e.i, 'execute', {step: 3});
          break;
        case 'CASE_STATUS':
          if (p.status === 'ESCALATED' && S.outcomeDone && !S.endedDone && S.intent !== null) {
            S.endedDone = true;
            B(10, 'The case ended ESCALATED after the write attempt. A human must check the account.', 'exe', 'cli', 'ESCALATED', e.i, 'ended', {}, 4200);
          }
          break;
        default: break;
      }
    }
    const lastIdx = events.length ? events[events.length - 1].i : 0;
    if (ctx.finished && S.stopSeen && !S.outcomeDone) outcome(lastIdx);
    if (ctx.finished && events.length) {
      B(11, 'verify-log walks every entry, recomputing hashes, and checks the Ed25519 signatures on each checkpoint.', 'cli', 'log', 'verify-log', lastIdx, 'verify', {}, 5200);
      B(11, 'Done. One case, and a log nobody can quietly edit.', 'log', 'cli', 'OK', lastIdx, 'done', {}, 4000);
    }
    return beats;
  }

  const api = {NODES, STAGES, summarise, derive, buildBeats, short, roleOf};
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.ShieldFlow = api;
})(typeof window !== 'undefined' ? window : globalThis);
