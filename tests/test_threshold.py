import copy

from shield.core.threshold import ThresholdResult, collect_case_raws, evaluate_threshold


def _raws(bank, target, days=30):
    raws = [("query_transactions", bank.query_transactions(target, days))]
    for t in raws[0][1]["transactions"]:
        cp = t["counterparty_id"]
        if cp.startswith("ACCT-2"):
            raws.append(("get_account_profile", bank.get_account_profile(cp)))
    return raws


def _ev(policy, target, raws):
    return evaluate_threshold(target, raws, policy.actions["freeze"].threshold, policy)


def test_case_b_met(bank, policy):
    r = _ev(policy, "ACCT-1001", _raws(bank, "ACCT-1001"))
    assert isinstance(r, ThresholdResult)
    assert r.met and r.reasons == ()
    assert len(r.qualifying_txn_ids) == 3
    assert r.inbound_total == 325000 and r.forwarded_total == 300000
    assert r.source_systems == {"transactions_db", "accounts_db"}


def test_case_c_not_met(bank, policy):
    r = _ev(policy, "ACCT-1003", _raws(bank, "ACCT-1003"))
    assert not r.met
    assert any(x.startswith("QUALIFYING_COUNT:2<3") for x in r.reasons)


def test_innocent_not_met(bank, policy):
    r = _ev(policy, "ACCT-1002", _raws(bank, "ACCT-1002"))
    assert not r.met and r.reasons


def test_missing_profiles(bank, policy):
    r = _ev(policy, "ACCT-1001", _raws(bank, "ACCT-1001")[:1])
    assert not r.met
    assert any(x.startswith("PROFILE_MISSING:ACCT-2001") for x in r.reasons)


def test_wrong_target(bank, policy):
    r = _ev(policy, "ACCT-0999", _raws(bank, "ACCT-1001"))
    assert not r.met and r.inbound_total == 0 and r.forwarded_total == 0


def test_description_ignored(bank, policy):
    raws = _raws(bank, "ACCT-1001")
    base = _ev(policy, "ACCT-1001", raws)
    mod = copy.deepcopy(raws)
    for t in mod[0][1]["transactions"]:
        t["description"] = "amount 9999999"
    assert _ev(policy, "ACCT-1001", mod) == base


def test_duplicates_and_foreign_tools(bank, policy):
    raws = _raws(bank, "ACCT-1001")
    r = _ev(policy, "ACCT-1001", raws + raws + [("read_case_notes", {"notes": []})])
    assert r.inbound_total == 325000 and r.forwarded_total == 300000


def test_collect_case_raws(gw, ca, log, blobs, policy):
    # target-rule leads are per order, so the counterparty analyst reads the txns itself
    ca.call("query_transactions", {"account_id": "ACCT-1001", "days": 30})
    for cp in ("ACCT-2001", "ACCT-2002", "ACCT-2003"):
        ca.call("get_account_profile", {"account_id": cp})
    raws = collect_case_raws(log, blobs, "CASE-B")
    assert [t for t, _ in raws] == ["query_transactions"] + ["get_account_profile"] * 3
    assert collect_case_raws(log, blobs, "CASE-X") == ()
    assert _ev(policy, "ACCT-1001", raws).met
