"""The Bifröst gateway: where the hospital's traffic lands in the cloud.

Two doors, the same two every PACS has:
  * DICOM (port 11112): scanners push images with C-STORE; anyone can ping with C-ECHO.
  * HL7 over MLLP (port 2575): the RIS sends orders and gets an ACK back.

Images go to the blob store (stand-in for Azure Blob Storage), and an index goes to SQLite
(stand-in for SQL Server). Logs never contain patient names or IDs, only a pseudonym.
"""

from __future__ import annotations

import logging
import os
import socket
import socketserver
import sqlite3
import threading
from contextlib import closing

from pynetdicom import AE, evt
from pynetdicom.presentation import AllStoragePresentationContexts, VerificationPresentationContexts

from . import hl7
from .common import AE_TITLE, DICOM_PORT, MLLP_PORT, Realms, iso, pseudonym, sha256_file

logging.getLogger("pynetdicom").setLevel(logging.WARNING)

SCHEMA = """
CREATE TABLE IF NOT EXISTS studies (
    study_uid TEXT PRIMARY KEY, patient_id TEXT, patient_name TEXT, accession TEXT,
    modality TEXT, description TEXT, study_date TEXT, received_at TEXT);
CREATE TABLE IF NOT EXISTS instances (
    sop_uid TEXT PRIMARY KEY, study_uid TEXT, series_uid TEXT, path TEXT,
    sha256 TEXT, bytes INTEGER, received_at TEXT);
CREATE TABLE IF NOT EXISTS orders (
    accession TEXT PRIMARY KEY, patient_id TEXT, patient_name TEXT, procedure TEXT,
    modality TEXT, received_at TEXT);
"""

REQUIRED_TAGS = ("PatientID", "StudyInstanceUID", "SeriesInstanceUID", "SOPInstanceUID", "Modality")

# DICOM status codes
SUCCESS = 0x0000
CANNOT_UNDERSTAND = 0xC000
OUT_OF_RESOURCES = 0xA700


class MllpServer(socketserver.ThreadingTCPServer):
    # Quick restarts on Linux/macOS need SO_REUSEADDR; on Windows it allows double binding, so leave it off.
    allow_reuse_address = os.name != "nt"


def port_in_use(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def connect(r: Realms) -> sqlite3.Connection:
    r.asgard.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(r.db, timeout=10)
    con.executescript(SCHEMA)
    return con


class Gateway:
    def __init__(self, r: Realms, host: str = "127.0.0.1", dicom_port: int = DICOM_PORT, mllp_port: int = MLLP_PORT):
        self.r, self.host, self.dicom_port, self.mllp_port = r, host, dicom_port, mllp_port
        self._lock = threading.Lock()
        self._dicom = None
        self._mllp = None
        self.log = logging.getLogger("bifrost.gateway")
        if not self.log.handlers:
            r.asgard.mkdir(parents=True, exist_ok=True)
            h = logging.FileHandler(r.asgard / "gateway.log", encoding="utf-8")
            h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
            self.log.addHandler(h)
            self.log.setLevel(logging.INFO)
        with closing(connect(r)):
            pass

    # ---- DICOM ------------------------------------------------------------------------

    def on_echo(self, event) -> int:
        self.log.info("C-ECHO from %s", event.assoc.requestor.ae_title)
        return SUCCESS

    def on_store(self, event) -> int:
        try:
            ds = event.dataset
            ds.file_meta = event.file_meta
        except Exception:
            return CANNOT_UNDERSTAND
        missing = [t for t in REQUIRED_TAGS if not getattr(ds, t, None)]
        if missing:
            self.log.warning("rejected instance: missing %s", ",".join(missing))
            return CANNOT_UNDERSTAND

        folder = self.r.blob / ds.StudyInstanceUID / ds.SeriesInstanceUID
        path = folder / f"{ds.SOPInstanceUID}.dcm"
        try:
            folder.mkdir(parents=True, exist_ok=True)
            ds.save_as(path, enforce_file_format=True)
        except OSError:
            self.log.exception("blob write failed")
            return OUT_OF_RESOURCES

        digest, size, ts = sha256_file(path), path.stat().st_size, iso()
        with self._lock, closing(connect(self.r)) as con, con:
            con.execute(
                "INSERT OR IGNORE INTO studies VALUES (?,?,?,?,?,?,?,?)",
                (ds.StudyInstanceUID, ds.PatientID, str(ds.get("PatientName", "")), ds.get("AccessionNumber", ""),
                 ds.Modality, ds.get("StudyDescription", ""), ds.get("StudyDate", ""), ts),
            )
            con.execute(
                "INSERT OR REPLACE INTO instances VALUES (?,?,?,?,?,?,?)",
                (ds.SOPInstanceUID, ds.StudyInstanceUID, ds.SeriesInstanceUID,
                 str(path.relative_to(self.r.asgard)), digest, size, ts),
            )
        self.log.info("stored %s instance for %s (accession %s) from %s",
                      ds.Modality, pseudonym(ds.PatientID), ds.get("AccessionNumber", "?"), event.assoc.requestor.ae_title)
        return SUCCESS

    # ---- HL7 --------------------------------------------------------------------------

    def on_hl7(self, raw: str) -> str:
        try:
            order = hl7.order_from(hl7.parse(raw))
            if not order["message_type"].startswith("ORM") or not order["accession"]:
                raise ValueError("expected ORM^O01 with an accession number")
            with self._lock, closing(connect(self.r)) as con, con:
                con.execute(
                    "INSERT OR REPLACE INTO orders VALUES (?,?,?,?,?,?)",
                    (order["accession"], order["patient_id"], order["patient_name"], order["procedure"],
                     order["modality"], iso()),
                )
            self.log.info("order %s for %s accepted", order["accession"], pseudonym(order["patient_id"]))
            return hl7.build_ack(order["control_id"], ok=True)
        except Exception as e:  # always answer: a RIS waiting for an ACK will retry forever
            self.log.warning("HL7 rejected: %s", e)
            control = hl7.field(hl7.parse(raw), "MSH", 10, default="UNKNOWN") if raw else "UNKNOWN"
            return hl7.build_ack(control, ok=False, text=str(e)[:80])

    # ---- lifecycle --------------------------------------------------------------------

    def start(self) -> "Gateway":
        # On Windows, SO_REUSEADDR lets a second server bind a port that is already in use, and
        # traffic then goes to whichever one Windows picks. Refuse to start instead.
        for port in (self.dicom_port, self.mllp_port):
            if port_in_use(self.host, port):
                raise RuntimeError(f"Port {port} on {self.host} is already in use. Is another Bifröst gateway running?")

        ae = AE(ae_title=AE_TITLE)
        ae.supported_contexts = AllStoragePresentationContexts + VerificationPresentationContexts
        ae.maximum_pdu_size = 0
        self._dicom = ae.start_server(
            (self.host, self.dicom_port), block=False,
            evt_handlers=[(evt.EVT_C_STORE, self.on_store), (evt.EVT_C_ECHO, self.on_echo)],
        )

        gateway = self

        class MllpHandler(socketserver.BaseRequestHandler):
            def handle(self):
                buf = b""
                while hl7.FS + hl7.CR not in buf:
                    chunk = self.request.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                self.request.sendall(hl7.frame(gateway.on_hl7(hl7.unframe(buf))))

        self._mllp = MllpServer((self.host, self.mllp_port), MllpHandler)
        self._mllp.daemon_threads = True
        threading.Thread(target=self._mllp.serve_forever, daemon=True).start()
        self.log.info("Bifröst open: DICOM %s:%s  HL7 %s:%s", self.host, self.dicom_port, self.host, self.mllp_port)
        return self

    def stop(self) -> None:
        if self._dicom:
            self._dicom.shutdown()
        if self._mllp:
            self._mllp.shutdown()
            self._mllp.server_close()
        self.log.info("Bifröst closed")
        for h in list(self.log.handlers):  # release gateway.log so Ragnarök can delete the folder
            h.close()
            self.log.removeHandler(h)

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()


# ---- worklist reconciliation ----------------------------------------------------------


def reconcile(r: Realms) -> dict:
    """Match orders (HL7) to studies (DICOM) by accession number, the PACS admin's daily chore."""
    with closing(connect(r)) as con:
        con.row_factory = sqlite3.Row
        studies = {row["accession"]: dict(row) for row in con.execute(
            "SELECT s.*, COUNT(i.sop_uid) AS instances FROM studies s "
            "LEFT JOIN instances i USING (study_uid) GROUP BY s.study_uid")}
        orders = {row["accession"]: dict(row) for row in con.execute("SELECT * FROM orders")}

    rows = []
    for acc in sorted(set(studies) | set(orders)):
        s, o = studies.get(acc), orders.get(acc)
        status = "matched" if s and o else ("orphan study" if s else "scheduled")
        src = s or o
        rows.append({
            "accession": acc,
            "patient": pseudonym(src["patient_id"]),
            "patientName": src["patient_name"],
            "modality": src["modality"],
            "description": (s or {}).get("description") or (o or {}).get("procedure", ""),
            "instances": (s or {}).get("instances", 0),
            "status": status,
        })
    return {
        "generated": iso(),
        "rows": rows,
        "matched": sum(r_["status"] == "matched" for r_ in rows),
        "orphans": sum(r_["status"] == "orphan study" for r_ in rows),
        "scheduled": sum(r_["status"] == "scheduled" for r_ in rows),
    }


def inventory(r: Realms) -> dict:
    """Study UIDs and instance counts currently in Asgard."""
    if not r.db.exists():
        return {"studies": {}, "instances": 0}
    with closing(sqlite3.connect(r.db)) as con:
        studies = dict(con.execute(
            "SELECT s.accession, COUNT(i.sop_uid) FROM studies s LEFT JOIN instances i USING (study_uid) "
            "GROUP BY s.study_uid").fetchall())
        n = con.execute("SELECT COUNT(*) FROM instances").fetchone()[0]
    return {"studies": studies, "instances": n}
