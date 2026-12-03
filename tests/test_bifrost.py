import copy
import socket
from pathlib import Path

import pytest

from bifrost import heimdall, hl7, idunn, midgard, mimir, ravens
from bifrost.bridge import Gateway, inventory, reconcile
from bifrost.common import DEFAULT_BASELINE, realms


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def world(tmp_path):
    r = realms(tmp_path / "runtime")
    midgard.forge(r)
    ports = {"dicom_port": free_port(), "mllp_port": free_port()}
    gw = Gateway(r, "127.0.0.1", ports["dicom_port"], ports["mllp_port"]).start()
    yield r, ports
    gw.stop()


# ---- HL7 ------------------------------------------------------------------------------


def test_orm_round_trip():
    msg = hl7.build_orm(control_id="MSG1", patient_id="MG-1", patient_name="ASKR^TEST", birth_date="19700101",
                        sex="M", accession="ACC-9", procedure="CTCHEST^CT Chest", modality="CT")
    order = hl7.order_from(hl7.parse(msg))
    assert order == {"control_id": "MSG1", "message_type": "ORM^O01", "patient_id": "MG-1",
                     "patient_name": "ASKR^TEST", "accession": "ACC-9", "procedure": "CT Chest", "modality": "CT"}


def test_ack_codes():
    assert hl7.field(hl7.parse(hl7.build_ack("X1", ok=True)), "MSA", 1) == "AA"
    assert hl7.field(hl7.parse(hl7.build_ack("X1", ok=False)), "MSA", 2) == "X1"


# ---- gateway --------------------------------------------------------------------------


def test_gateway_accepts_studies_and_orders(world):
    r, p = world
    assert midgard.echo("127.0.0.1", p["dicom_port"])["ok"]
    acks = midgard.send_orders(r, midgard.exams(late=False), "127.0.0.1", p["mllp_port"])
    assert {a["ack"] for a in acks} == {"AA"}
    sent = midgard.send_studies(r, midgard.exams(late=False), "127.0.0.1", p["dicom_port"])
    assert sent and all(s["status"] == "0x0000" for s in sent)

    wl = reconcile(r)
    assert (wl["matched"], wl["orphans"], wl["scheduled"]) == (2, 1, 1)
    # stored files match the checksums in the index
    assert inventory(r)["instances"] == 8


def test_gateway_rejects_garbage_hl7_with_ae(world):
    r, p = world
    reply = hl7.parse(hl7.mllp_send("127.0.0.1", p["mllp_port"], "MSH|^~\\&|X|Y|Z|W|20260101||ADT^A01|C9|P|2.5.1\r"))
    assert hl7.field(reply, "MSA", 1) == "AE"


def test_logs_never_contain_patient_ids(world):
    r, p = world
    midgard.send_studies(r, midgard.exams(late=False), "127.0.0.1", p["dicom_port"])
    log = (r.asgard / "gateway.log").read_text(encoding="utf-8")
    assert "stored" in log
    for exam in midgard.EXAMS:
        assert exam.patient_id not in log and exam.name not in log


def test_second_gateway_on_same_ports_is_refused(world, tmp_path):
    r, p = world
    second = Gateway(realms(tmp_path / "other"), "127.0.0.1", p["dicom_port"], p["mllp_port"])
    with pytest.raises(RuntimeError, match="already in use"):
        second.start()


# ---- Mímir and Ragnarök ---------------------------------------------------------------


def test_ragnarok_restores_everything_backed_up_and_loses_the_rest(world):
    r, p = world
    midgard.send_studies(r, midgard.exams(late=False), "127.0.0.1", p["dicom_port"])
    mimir.backup(r)
    midgard.send_studies(r, midgard.exams(late=True), "127.0.0.1", p["dicom_port"])

    result = mimir.ragnarok(r, quiet=True)
    assert result["lostAccessions"] == ["ACC-0005"]
    assert result["studiesAfter"] == 3 and result["instancesAfter"] == 8


def test_damaged_backup_is_refused(world):
    r, p = world
    midgard.send_studies(r, midgard.exams(late=False), "127.0.0.1", p["dicom_port"])
    point = Path(mimir.backup(r)["path"])
    victim = next((point / "blob").rglob("*.dcm"))
    victim.write_bytes(b"bit rot")
    with pytest.raises(RuntimeError, match="damaged"):
        mimir.restore(r, point)


# ---- Heimdall, ravens, Iðunn ----------------------------------------------------------


def test_heimdall_finds_the_planted_problems():
    report = heimdall.audit(heimdall.load_estate())
    found = {(f["rule"], f["resource"]) for f in report["findings"]}
    assert ("NSG-01", "nsg-app") in found
    assert ("STG-01", "stexportsdev") in found
    assert ("LOC-01", "stexportsdev") in found
    assert ("BKP-01", "vm-sql-02") in found
    assert ("IAM-01", "odin@asgard.example") in found
    assert ("IAM-02", "loki@partner.example") in found
    # well-configured things stay quiet
    assert not [f for f in report["findings"] if f["resource"] in ("stasgardimages", "thor@asgard.example")]


def test_heimdall_passes_a_fixed_estate():
    estate = copy.deepcopy(heimdall.load_estate())
    estate["resources"] = [x for x in estate["resources"] if x["name"] != "stexportsdev"]
    for x in estate["resources"]:
        x["properties"]["backupProtected"] = True
        x["properties"]["enablePurgeProtection"] = True
        rules = x["properties"].get("securityRules", [])
        x["properties"]["securityRules"] = [s for s in rules if s["sourceAddressPrefix"] != "*"]
    estate["roleAssignments"] = [a for a in estate["roleAssignments"] if a["principal"] not in
                                 ("odin@asgard.example", "loki@partner.example")]
    assert heimdall.audit(estate)["findings"] == []


def test_muninn_flags_full_disk_and_expiring_cert():
    checks = ravens.muninn(heimdall.load_estate())
    bad = {(x["target"], x["check"], x["status"]) for x in checks if x["status"] != "ok"}
    assert ("vm-pacs-02", "Disk D:", "critical") in bad
    assert ("vm-ingest-01", "Certificate dicom-tls", "warning") in bad


def test_idunn_flags_stale_sql_secondary_and_plans_secondary_first():
    import json
    baseline = json.loads(DEFAULT_BASELINE.read_text(encoding="utf-8"))
    rows = {x["vm"]: x for x in idunn.assess(heimdall.load_estate(), baseline)}
    assert rows["vm-sql-02"]["status"] == "high"
    assert rows["vm-pacs-01"]["status"] == "ok"
    plan = idunn.rolling_plan(list(rows.values()))
    assert plan.index(next(s for s in plan if s.startswith("vm-sql-02"))) < plan.index(
        next(s for s in plan if s.startswith("Fail ag-asgard")))
