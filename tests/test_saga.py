"""The whole saga, end to end, against the local AWS emulator (needs terraform on PATH)."""

import json

import pytest

from bifrost import realm, saga


@pytest.mark.saga
def test_the_saga_ends_with_asgard_standing(tmp_path):
    home = realm.Home.at(tmp_path)
    summary = saga.run(home)

    # Act 1: the gate passes clean code and blocks Loki's PR
    assert summary["gate"]["asgard"]["passed"] and not summary["gate"]["loki_pr"]["passed"]
    # Act 4: Huginn saw the risk before the attack
    before = realm.read_json(home.reports / "huginn-before.json")
    assert any(f["law"] == "TYR-IAM-02" and f["resource"] == "iam_user:hodr" for f in before["findings"])
    assert any(d["resource"] == "iam_user:hodr" for d in before["drift"])
    # Act 6: every attack step maps to a detection, all in one incident
    attack = realm.read_json(home.reports / "loki.json")
    watch = realm.read_json(home.reports / "muninn.json")
    detected = {a["technique"] for a in watch["alerts"]}
    assert {s["technique"] for s in attack["steps"]} <= detected
    assert summary["detect"]["incidents"] == 1
    # Act 7: containment proven by replaying the attacker's keys
    thor = realm.read_json(home.reports / "thor.json")
    assert thor["contained"] and all(r["result"] != "ok" for r in thor["replay"])
    # The evidence file matches its recorded hash (chain of custody)
    assert realm.sha256_file(tmp_path / "evidence" / f"{thor['incident']}.jsonl") == thor["evidence"]["sha256"]
    # Act 8: nothing lost
    assert summary["recovery"]["verified"] == summary["recovery"]["objects"] == 12
    assert summary["recovery"]["rpo_objects_lost"] == 0
    # Act 9: back to what the code says
    assert summary["posture_after"] == {"score": 100, "findings": 0, "drift": 0, "terraform_exit_code": 0}
    # Every API call was audited, and no secret ever reached the log
    trail = (tmp_path / "trail" / "events.jsonl").read_text(encoding="utf-8")
    assert len(trail.splitlines()) == summary["trail_events"]
    assert all(json.loads(line)["eventID"] for line in trail.splitlines())
    assert "secretaccesskey" not in trail.lower() and "password" not in trail.lower()
    # Reports exist
    assert (home.reports / "index.html").stat().st_size > 10_000
    assert "Root cause" in (home.reports / "postmortem.md").read_text(encoding="utf-8")
