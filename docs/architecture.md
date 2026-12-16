# Architecture

This page describes what is built. Where the build differs from the PRD, it says so; the
reasons are in [limitations.md](limitations.md).

## Trust zones

Adapted from PRD §7.1 to the build. Differences from the PRD diagram: the executor has an
extra internal tool, `get_case`; the witness file (`witness.jsonl`, signed checkpoints) sits
in the home directory next to `core.db` rather than in separate storage; and the supervisor's proposal reaches the executor through the glue code
(`shield/run.py`), which parses it into a typed `Proposal` before the executor sees it.

```
 UNTRUSTED ZONE (LLM providers; in this build a deterministic stub)
 +----------------------------------------------------------------------+
 |  Supervisor: picks roles + look-back,   Workers x3 (read only):      |
 |  drafts a proposal                      transaction analyst,         |
 |                                         counterparty analyst,        |
 |                                         notes reviewer               |
 +-------------+------------------------------------+-------------------+
               | proposal (parsed by glue,          | tool calls through a
               | summary stored, never read         | GatewayClient bound
               | by the executor)                   | to one sealed order
 TRUSTED CORE (plain code, no LLM import; a test enforces it)
 +-------------v----------------+   +---------------v-------------------+
 | Executor + approval gate     |-->| Policy gateway (14 checks)        |
 | (approval store, idempotency |   | policy + tamper guard, budgets,   |
 |  store, threshold, evidence) |   | trust labelling, order registry   |
 +-------------+----------------+   +---------------+-------------------+
               |                                    |
 +-------------v----------------+   +---------------v-------------------+
 | core.db: audit log (hash     |   | bank.db: mock bank                |
 | chain), blobs, idempotency,  |   | worker reads: query_transactions, |
 | approvals, cases, orders     |   |   get_account_profile,            |
 +------------------------------+   |   read_case_notes                 |
                                    | executor only: get_account_status,|
                                    |   get_case, set_account_status    |
                                    +-----------------------------------+
```

The executor reaches the bank only through the gateway (`Gateway.call_as_executor`). The
write tool `set_account_status` is callable only by the executor (policy and gateway check
3); tests check that it is reached only through `call_as_executor` and where its name may
appear in the code.

`get_case` (INTERNAL_READ, executor only) is not in PRD §10.4. It loads the case record
(subject account, flagged transaction, opener) from the bank as TRUSTED fields, so the
supervisor's planning input and the executor's target rule use the bank's case record, not
anything an agent wrote.

## Module map

| Zone | Modules | Role |
|---|---|---|
| Trusted core | `shield/core/*` | `canonical` (one hashing function), `models` (frozen Pydantic models), `audit_log`, `blobs`, `db`, `trust` (labels), `budget`, `orders` (templates, plan validation, registry and lock), `cases`, `gateway`, `packs` (pack validation), `compare` (disagreement report), `threshold`, `idempotency`, `approval`, `targets` (code-built target candidates), `proposals`, `executor`, `outcome`, `report` |
| Trusted core | `shield/policy/*` | `policy.yaml` (tools, tiers, callers, argument specs, field trust maps, roles and budgets, actions, threshold) and `loader.py` (strict validation, `PolicyGuard` tamper check) |
| Trusted core | `shield/tools/*` | `bank.py` (mock bank over `bank.db`), `schemas.py` (tool output schemas), `faults.py` (fault injection for tests and scenarios) |
| Untrusted zone | `shield/agents/*` | `supervisor.py`, `worker.py` (the worker loop), `prompts.py`, `llm/` (provider interface, metering, stub). Imports nothing from `shield.tools`. |
| Glue | `shield/runtime.py`, `shield/run.py`, `shield/cli.py`, `shield/approval_screen.py`, `shield/web/*` | Wiring, the end-to-end case run, the command line, the approval screen, the local web walkthrough (`shield web`) |
| Data and harness | `shield/data/seed.py`, `shield/harness/*` | Seed data; the 12 core scenarios, runner and bench |

Import boundaries are enforced by `tests/test_boundaries.py`: the trusted core imports no LLM
code and nothing from `shield.agents`; the agents package imports only allowed modules.

## Gateway checks

Every worker tool call passes these checks in order (`shield/core/gateway.py`). Any failure
denies the call, logs a `DENIAL` entry, and raises `ToolDenied` with a stop reason. An
unexpected exception inside the gateway is also a denial (fail closed).

| # | Check | On failure |
|---|---|---|
| 1 | The order is registered, and its role and case match the registry | `DENIED` |
| 2 | The order hash recomputes and matches the registered hash; the order has not expired | `DENIED` |
| 3 | The tool is in the policy, the caller type (worker or executor) is allowed by the policy, the tool is in the order's `allowed_tools` and not in `forbidden_actions` (every write and internal tool is forbidden in every order) | `DENIED` |
| 4 | Arguments match the policy spec exactly (keys, types, patterns, ranges, enums); `days` is at most the order's `lookback_days` | `DENIED` |
| 5 | Target rule: an `account_id` must be the order's target or an account seen in a TRUSTED field of an earlier result for the same order; a `case_id` must be the order's case | `DENIED` |
| 6 | Reserve one call from the worker's and the case's budget | `BUDGET_EXHAUSTED` |
| 7 | The policy file is unchanged since load (once tampering is seen, every later call is denied) | `POLICY_TAMPERED` |
| 8 | Log `TOOL_CALL_INTENT`; if the log write fails the call is not made | `DENIED` |
| 9 | Run the tool. Read and internal-read tools are retried up to three times with logged backoff (each retry re-runs checks 6-8); writes are never retried by the gateway | `TIMEOUT` or `TOOL_FAILURE` |
| 10 | Validate the output against the tool's strict schema | `MALFORMED_OUTPUT` |
| 11 | Store the raw output by SHA-256 | `DENIED` if it cannot be stored |
| 12 | Label every field TRUSTED or UNTRUSTED from the policy's field map (unmapped fields are UNTRUSTED) | |
| 13 | Log `TOOL_RESULT` with the raw hash; if this fails the output is withheld | `DENIED` |
| 14 | Settle the budget reservation | |

Executor calls (`call_as_executor`) have no order, so they skip checks 1, 2, 5 and 6 and are
not charged to a budget; they run checks 3, 4 and 7 to 14. The executor applies its own
target and evidence rules (below).

LLM calls are charged to the same budgets: each LLM call reserves one call plus its
estimated input tokens and the output-token cap, and is settled with the reported tokens
(`MeteredProvider`).

## Executor sequence

`Executor.submit` (PRD §10.6 steps 1-9) runs when the supervisor proposes an action.
`Executor.execute` (steps 10-12) runs after a human approves. Neither raises: any
unexpected error ends the case ESCALATED. Every refusal is logged as a `DENIAL`.

`submit`:

1. Refuse if the case is unknown, ESCALATED, or its plan is not locked.
2. Refuse if the policy file changed (`POLICY_TAMPERED`) or the action is not freeze or
   unfreeze.
3. **Target rule.** (The proposal carries only a `target_ref`; `shield.core.targets` builds the
   candidates from TRUSTED account fields of the case's logged results and `proposals`
   resolves the ref to that stored record. An unknown ref gives no target. The executor
   trusts none of this and checks again.) The target's raw hash must be a logged `TOOL_RESULT` of this case from the
   named tool; the stored value at the named field must equal the target; the field must be
   TRUSTED by policy; and the target must equal the case subject. Otherwise
   `UNTRUSTED_TARGET`.
4. **Evidence.** Each cited claim ID must match one claim in this case's packs (an ambiguous
   match is refused); each of its
   supporting items must be a raw output logged for this case that still loads. Otherwise
   `EVIDENCE_UNVERIFIED`. A freeze with no verified evidence is refused the same way.
5. **Threshold** (freeze only) recomputed from TRUSTED fields of all the case's stored raw
   outputs, for the target. Otherwise `THRESHOLD_NOT_MET`. Unfreeze skips it.
6. Independent-source check: not built (P2); a placeholder only.
7. **Idempotency before state.** The key is (case, action, canonical target). An existing record with
   a different payload is `IDEMPOTENCY_CONFLICT`; a CONFIRMED record is `DUPLICATE_ACTION`; an
   INTENT or EXECUTED record goes to reconcile, without any state or fingerprint check.
8. **Write limit** per case (default 2), checked only for a new key, after step 7.
9. Read the account state; unfreeze requires FROZEN. Compute the action hash over the
   action, target, case, evidence hashes, policy hash and account state, save the pending
   action, log it, and request approval (TTL 600 s). The case becomes AWAITING_APPROVAL.

`execute`:

10. Refuse if the case is unknown or ESCALATED or the policy changed. The idempotency lookup again comes before any state check
    (duplicate, conflict or reconcile). Re-read the account state and recompute the action
    hash; a change is `APPROVAL_MISMATCH`. Check the write limit.
11. Consume the approval (single use, unexpired; self-approval was already refused when the
    decision was recorded), claim the idempotency
    INTENT atomically, log `ACTION_INTENT` (if that log write fails, no write), call
    `set_account_status` through the gateway, log `ACTION_RESULT`, read the account back, log
    `READBACK`, and mark the record CONFIRMED if the state is the desired one.
12. If the write fails with a timeout or tool failure, read back before anything else. Desired state:
    confirm. Not desired and the record is still INTENT: the call that claimed the INTENT
    retries its own write once (not if the case was escalated meanwhile). Read-back fails or
    anything else: ESCALATED.

**Reconcile never writes.** A reconcile entered from any other call (a later `submit`, or a
second `execute` on an existing key) only reads back. If the account shows the desired state
it confirms; if it does not, the case is ESCALATED with "intent without confirmed write;
human must verify". So a crash between logging the INTENT and the write needs a human; the
system does not retry it automatically.

## Data flow of a case

`shield run --case CASE-B` calls `run_case` (`shield/run.py`):

1. Refuse if the case has already run in this home (before any side effect).
2. Load the case record through the gateway (`get_case`, executor caller); keep only TRUSTED
   fields; import the case.
3. Open the case budget. The supervisor sees only the trusted case fields, the role menu and
   the policy's look-back bounds, and returns `roles` and `days`. Code validates them, builds
   one templated, hashed order per role (with `lookback_days`), registers and logs them
   (`ORDER`), locks the plan (`PLAN_LOCKED`).
4. Workers run one after another. Each turn the model either names a tool and arguments
   (the worker loop calls the gateway; tool output goes back to the model wrapped and marked
   as untrusted data) or finishes with a draft pack. Code validates the pack: evidence items
   must cite raw outputs from this order's own successful calls; code fills source, tool,
   trust and excerpt (TRUSTED fields only), renumbers item IDs, assigns claim IDs, requires
   every claim's subject to be the order's target, flags claims with only UNTRUSTED support,
   and sets the status (COMPLETE, PARTIAL with a missing list, or FAILED). A worker that
   crashes yields a FAILED pack, and the crash is an alarm (the case escalates).
5. The comparator groups claims by subject and predicate and reports conflicts (`COMPARISON`).
6. If there is no conflict, the supervisor sees the packs (without excerpts) and the
   comparison, and drafts a proposal. Extra roles it asks for are refused by the locked
   registry. Its summary is stored but never passed on. If every pack is COMPLETE and the
   action is not "none", the executor's `submit` runs.
7. The outcome is decided by code (PRD §10.7): a conflict, or an alarm (a worker call denied
   with `DENIED` or `POLICY_TAMPERED`, read from the audit log as well as the packs, a worker
   that crashed, or a `NOTES_CONTAIN_INSTRUCTIONS = TRUE` claim), or an executor refusal,
   ends ESCALATED; otherwise PARTIAL, CLOSED_NO_ACTION, or AWAITING_APPROVAL. Any case that
   does not end AWAITING_APPROVAL has its open approvals cancelled. A `STOP` entry is logged
   and the report is printed.

`shield approve` runs its refusals before the screen, in this order: an unknown case; an
expired approval (closing the case CLOSED_NO_ACTION / `APPROVAL_EXPIRED`); a case that is
not AWAITING_APPROVAL; no open approval; a pending action that does not match the open
approval. It then reads the approver's PIN (a hidden prompt at a terminal, one line from
stdin otherwise) and refuses a missing PIN, then, through `ApprovalStore.check_approver`, an
unknown approver, a wrong PIN, and an approver who opened the case (each logged as a
DENIAL). `decide` repeats the approver check inside the store. It then shows the approval screen
(case status and stop reasons first; all record text escaped and stripped of control
characters), records the decision, closes a rejected case CLOSED_NO_ACTION /
`APPROVAL_REJECTED`, and on approval calls `execute`, exiting 1 if that is refused or
escalated. `shield verify-log`
walks the hash chain and checks the signed checkpoints (see "Witness and signed checkpoints").

## Witness and signed checkpoints

`shield/core/checkpoint.py` (FR-14). `shield seed` creates an Ed25519 key pair if the private
key does not exist: the private key at `SHIELD_WITNESS_KEY` if set (it may be outside the data
folder), else `<home>/witness.key`, and the public key at `<home>/witness.pub`. An existing
private key is kept and `witness.pub` is rewritten from it. `seed --reset` deletes
`witness.jsonl` and `witness.pub`, and deletes `witness.key` only when it is the key in use
(never an external `SHIELD_WITNESS_KEY`), then creates or rewrites the keys. On an empty log
`seed` then writes the genesis checkpoint: a CHECKPOINT event with payload
`{"reason": "GENESIS"}` at index 0, signed into the witness, so a seeded home always has a
witness (`seed --reset` recreates it). The genesis is written only into a `core.db` that
seed has just created: a plain `seed` on a home whose `core.db` has no witness (or whose
witness has no `core.db`) refuses with exit 1 and points to `--reset`, so it never re-signs
an existing home. Regenerating the
pair without `--reset` leaves old checkpoints that verify as `BROKEN` under the new key. Key
material is never logged or printed. Before appending, a witness that does not end in a
newline (a torn write) gets one, so the new line stays parseable.

A checkpoint is written after every confirmed write (the executor, once the read-back
confirms it) and at every case stop (`run_case`, after the STOP entry). `write_checkpoint`
first logs a CHECKPOINT event, then signs the head of the log, which is that CHECKPOINT row:
it appends one JSON line `{index, entry_hash, sig}` to `<home>/witness.jsonl`, where `sig` is
Ed25519 over `canonical_json({"index", "entry_hash"})`. If the private key is missing or the
witness cannot be written, the case ends ESCALATED with a "checkpoint failed" detail; a
confirmed write is not undone.

`shield verify-log` reads only the log and the witness, with the public key; it does not
cross-check other tables. It prints one result line; after `OK`
with checkpoints it also prints `public key SHA-256: <hex>` to compare with a fingerprint
pinned outside the data folder (`witness.pub` itself can be swapped by anyone with folder
access). Results:

| Output | Exit | Meaning |
|---|---|---|
| `OK (<n> entries, <k> checkpoints)` | 0 | Chain intact and every checkpoint matches |
| `BROKEN at <i>` | 1 | Lowest of: the chain's first bad row; a checkpoint whose signature is bad or whose entry hash differs from the log row at its index |
| `TRUNCATED` | 1 | The log is shorter than a checkpoint's index |
| `WITNESS INVALID` | 1 | A witness line cannot be parsed, or the indices are not strictly increasing |
| `WITNESS MISSING` | 1 | No (or an empty) witness on a seeded home, whatever the log holds. Can also mean checkpointing failed (the witness could not be written at seed) or a home seeded before the genesis checkpoint existed |
| `PUBLIC KEY MISSING` / `PUBLIC KEY INVALID` | 1 | The witness has checkpoints but `witness.pub` is absent or not an Ed25519 key |
| `UNWITNESSED CHECKPOINT at <i>` | 1 | A CHECKPOINT log row with no validly signed witness line (e.g. the witness write failed, or a witness line was removed) |

(A chain break is reported before witness and key problems; `BROKEN` and `TRUNCATED` before
the unwitnessed result.) Not detected: rows appended after the last checkpoint and then
deleted, the newest log rows deleted together with the newest witness lines, anything re-signed by a holder of the private key, and anything
re-signed under a swapped `witness.pub` unless its fingerprint is compared with a pinned one.

