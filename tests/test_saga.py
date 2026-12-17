"""The whole saga, end to end, against the local AWS emulator (needs terraform on PATH)."""

import json

import pytest

from bifrost import compliance, realm, saga


@pytest.mark.saga
def test_the_saga_ends_with_asgard_standing(tmp_path):
    home = realm.Home.at(tmp_path)
    summary = saga.run(home)

    # Act 1: the gate passes clean code and blocks Loki's PR, which opens one new attack path
    assert summary["gate"]["asgard"]["passed"] and not summary["gate"]["loki_pr"]["passed"]
    assert summary["gate"]["asgard"]["attack_paths"] == 0 and summary["gate"]["loki_pr"]["new_attack_paths"] == 1
    assert summary["gate"]["repo_secrets"] == 0
    # Act 4: Huginn saw the risk before the attack
    before = realm.read_json(home.reports / "huginn-before.json")
    assert any(f["law"] == "TYR-IAM-02" and f["resource"] == "iam_user:hodr" for f in before["findings"])
    assert any(d["resource"] == "iam_user:hodr" for d in before["drift"])
    # ...and Frigg predicted the exact path Loki then walked
    assert summary["posture_before"]["attack_paths"] == 1
    assert [w["path"] for w in summary["detect"]["predicted_paths_walked"]] == ["PATH-01"]
    # Act 5-6: the key came from the scraped dotfiles; every step inside AWS maps to a detection, in one incident
    attack = realm.read_json(home.reports / "loki.json")
    assert attack["steps"][0]["technique"] == "T1552.001"
    watch = realm.read_json(home.reports / "muninn.json")
    detected = {a["technique"] for a in watch["alerts"]}
    assert {s["technique"] for s in attack["steps"][1:]} <= detected
    assert summary["detect"]["incidents"] == 1
    # Act 7: containment proven by replaying the attacker's keys
    thor = realm.read_json(home.reports / "thor.json")
    assert thor["contained"] and all(r["result"] != "ok" for r in thor["replay"])
    # The evidence file matches its recorded hash (chain of custody)
    assert realm.sha256_file(tmp_path / "evidence" / f"{thor['incident']}.jsonl") == thor["evidence"]["sha256"]
    # Act 8: nothing lost
    assert summary["recovery"]["verified"] == summary["recovery"]["objects"] == 12
    assert summary["recovery"]["rpo_objects_lost"] == 0
    # Act 9: the guardrails would have stopped all but the undeniable call, and broken nothing
    g = summary["guardrails"]
    assert g["legit_broken"] == 0 and g["legit_calls"] > 100
    assert g["attack_blocked"] == g["attack_calls"] - 1 and g["paths_open_with"] == 0
    # Act 10: the console change was reverted automatically, and Asgard is back to its code
    assert summary["clickops"] == {**summary["clickops"], "alerts": 1, "remediated": 1}
    assert summary["posture_after"] == {"score": 100, "findings": 0, "drift": 0, "terraform_exit_code": 0, "attack_paths": 0}
    # Act 11: every automated control passes, and the evidence pack verifies (and catches tampering)
    for fw in summary["compliance"].values():
        assert fw["failed"] == 0
    assert compliance.verify_pack(home.reports, [tmp_path / "trail", tmp_path / "evidence"]) == []
    # Every API call was audited, and no secret ever reached the log
    trail = (tmp_path / "trail" / "events.jsonl").read_text(encoding="utf-8")
    assert len(trail.splitlines()) == summary["trail_events"]
    assert all(json.loads(line)["eventID"] for line in trail.splitlines())
    assert "secretaccesskey" not in trail.lower() and "password" not in trail.lower()
    # Reports exist
    assert (home.reports / "index.html").stat().st_size > 10_000
    assert "Root cause" in (home.reports / "postmortem.md").read_text(encoding="utf-8")
