import json

import pytest

from blackbox import Run, merkle
from conftest import hijacked_agent


def test_merkle_proofs_all_sizes():
    for n in range(1, 18):
        hs = [f"{i:064x}" for i in range(n)]
        r = merkle.root(hs)
        for i in range(n):
            assert merkle.verify(hs[i], merkle.proof(hs, i), r)
        if n > 1:
            assert not merkle.verify(hs[0], merkle.proof(hs, 1), r)


def test_record_verify_and_detect_tamper(store):
    with Run("t", store) as r:
        hijacked_agent()
    v = store.verify(r.run_id)
    assert v["ok"] and v["merkle_ok"] and v["events"] > 4
    p = store.run_path(r.run_id)
    lines = p.read_text(encoding="utf-8").splitlines()
    ev = json.loads(lines[2]); ev["name"] = "evil"; lines[2] = json.dumps(ev)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    v = store.verify(r.run_id)
    assert not v["ok"] and v["first_bad"] == 3


def test_deleting_an_event_breaks_chain(store):
    with Run("t", store) as r:
        hijacked_agent()
    p = store.run_path(r.run_id)
    lines = p.read_text(encoding="utf-8").splitlines()
    del lines[3]
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert not store.verify(r.run_id)["ok"]


def test_inclusion_proof_for_alert(store):
    with Run("t", store) as r:
        hijacked_agent()
    alert = next(e for e in store.events(r.run_id) if e["type"] == "alert")
    pr = store.inclusion_proof(r.run_id, alert["seq"])
    assert merkle.verify(alert["hash"], pr["proof"], pr["root"])


def test_blob_store_roundtrip_and_dedup(store):
    big = {"x": "y" * 5000}
    a, b = store.put(big), store.put(big)
    assert a == b and store.get(a) == big
    assert store.get(store.put("small")) == "small"


def test_run_id_path_traversal_rejected(store):
    with pytest.raises(ValueError):
        store.run_path("../../etc/passwd")


def test_index_search_and_reindex(store):
    with Run("alpha", store, tags=["x"]):
        hijacked_agent()
    with Run("beta", store):
        pass
    assert [r["name"] for r in store.runs("alpha")] == ["alpha"]
    assert len(store.runs(flagged=True)) == 1
    assert store.reindex() >= 2


def test_signing(store):
    pytest.importorskip("cryptography")
    from blackbox.store import generate_keypair
    with Run("t", store) as r:
        hijacked_agent()
    priv, _ = generate_keypair()
    store.sign(r.run_id, priv)
    assert store.verify(r.run_id)["signature"] is True
