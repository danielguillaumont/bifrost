"""Just enough HL7 v2 to carry radiology orders from the hospital RIS to the PACS.

An order (ORM^O01) travels over MLLP, a thin TCP framing: <VT> message <FS><CR>.
The receiver always answers with an ACK: MSA|AA (accepted) or MSA|AE (error).
"""

from __future__ import annotations

import socket
from datetime import datetime

VT, FS, CR = b"\x0b", b"\x1c", b"\x0d"


def _ts(dt: datetime | None = None) -> str:
    return (dt or datetime.now()).strftime("%Y%m%d%H%M%S")


def build_orm(*, control_id: str, patient_id: str, patient_name: str, birth_date: str, sex: str,
              accession: str, procedure: str, modality: str) -> str:
    """A new-order message, the way a RIS asks the PACS to expect a study."""
    obr = [""] * 25
    obr[0], obr[1], obr[2], obr[4], obr[7] = "OBR", "1", accession, procedure, _ts()
    obr[18], obr[24] = accession, modality  # OBR-18 accession, OBR-24 diagnostic service (modality)
    segments = [
        f"MSH|^~\\&|MIDGARD_RIS|MIDGARD_HOSPITAL|BIFROST|ASGARD|{_ts()}||ORM^O01|{control_id}|P|2.5.1",
        f"PID|1||{patient_id}^^^MIDGARD^MR||{patient_name}||{birth_date}|{sex}",
        f"ORC|NW|{accession}|||SC",
        "|".join(obr),
    ]
    return "\r".join(segments) + "\r"


def parse(message: str) -> dict[str, list[list[str]]]:
    """Segment name -> list of field lists. Fields keep HL7 numbering: seg[1] is field 1."""
    out: dict[str, list[list[str]]] = {}
    for line in filter(None, message.replace("\n", "\r").split("\r")):
        fields = line.split("|")
        if fields[0] == "MSH":
            fields = ["MSH", "|"] + fields[1:]  # MSH-1 is the field separator itself
        out.setdefault(fields[0], []).append(fields)
    return out


def field(msg: dict, seg: str, num: int, comp: int | None = None, default: str = "") -> str:
    try:
        value = msg[seg][0][num]
    except (KeyError, IndexError):
        return default
    if comp is not None:
        parts = value.split("^")
        return parts[comp - 1] if len(parts) >= comp else default
    return value


def order_from(msg: dict) -> dict:
    return {
        "control_id": field(msg, "MSH", 10),
        "message_type": field(msg, "MSH", 9),
        "patient_id": field(msg, "PID", 3, 1),
        "patient_name": field(msg, "PID", 5),
        "accession": field(msg, "ORC", 2) or field(msg, "OBR", 18),
        "procedure": field(msg, "OBR", 4, 2) or field(msg, "OBR", 4, 1),
        "modality": field(msg, "OBR", 24),
    }


def build_ack(control_id: str, ok: bool, text: str = "") -> str:
    code = "AA" if ok else "AE"
    return (
        f"MSH|^~\\&|BIFROST|ASGARD|MIDGARD_RIS|MIDGARD_HOSPITAL|{_ts()}||ACK^O01|ACK{control_id}|P|2.5.1\r"
        f"MSA|{code}|{control_id}|{text}\r"
    )


def frame(message: str) -> bytes:
    return VT + message.encode("utf-8") + FS + CR


def unframe(data: bytes) -> str:
    return data.strip(VT).split(FS)[0].decode("utf-8")


def mllp_send(host: str, port: int, message: str, timeout: float = 5.0) -> str:
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.sendall(frame(message))
        buf = b""
        while FS + CR not in buf:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
    return unframe(buf)
