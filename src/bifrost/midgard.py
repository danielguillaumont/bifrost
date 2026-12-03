"""Midgard: the hospital on the ground. It has a RIS that books exams (HL7 orders)
and scanners that produce images (DICOM). Everything here is synthetic: no real patients.

The cast is the first humans of Norse myth: Askr and Embla, and Líf and Lífþrasir,
the two who survive Ragnarök. (In our drill, Lífþrasir does not survive. See mimir.py.)
"""

from __future__ import annotations

import time
import zlib
from dataclasses import dataclass
from datetime import date
from pathlib import Path

import numpy as np
from pydicom import dcmread
from pydicom.dataset import Dataset, FileMetaDataset
from pydicom.uid import ExplicitVRLittleEndian, PYDICOM_IMPLEMENTATION_UID, generate_uid
from pynetdicom import AE
from pynetdicom.sop_class import (
    ComputedRadiographyImageStorage,
    CTImageStorage,
    MRImageStorage,
    Verification,
)

from . import hl7
from .common import AE_TITLE, Realms

SOP_CLASS = {"CT": CTImageStorage, "MR": MRImageStorage, "CR": ComputedRadiographyImageStorage}


@dataclass(frozen=True)
class Exam:
    key: str
    name: str
    patient_id: str
    birth_date: str
    sex: str
    accession: str
    modality: str
    description: str
    procedure: str
    images: int
    has_order: bool = True
    has_images: bool = True
    late: bool = False  # arrives after the nightly backup


EXAMS = [
    Exam("askr", "ASKR^TEST", "MG-1001", "19700101", "M", "ACC-0001", "CT", "CT CHEST W/O CONTRAST", "CTCHEST^CT Chest", 3),
    Exam("embla", "EMBLA^TEST", "MG-1002", "19740312", "F", "ACC-0002", "MR", "MR BRAIN", "MRBRAIN^MR Brain", 3),
    # images with no order: the classic "orphan study" a PACS admin has to reconcile
    Exam("lif", "LIF^TEST", "MG-1003", "19881120", "F", "ACC-0003", "CR", "XR CHEST 2 VIEWS", "XRCHEST^XR Chest", 2, has_order=False),
    # an order with no images yet: booked, patient not scanned
    Exam("embla-us", "EMBLA^TEST", "MG-1002", "19740312", "F", "ACC-0004", "US", "US ABDOMEN", "USABD^US Abdomen", 0, has_images=False),
    # arrives after the backup, so a disaster drill will lose it (that gap is the RPO)
    Exam("lifthrasir", "LIFTHRASIR^TEST", "MG-1004", "19900606", "M", "ACC-0005", "CT", "CT HEAD", "CTHEAD^CT Head", 3, late=True),
]


def _phantom(seed: int, size: int = 64) -> np.ndarray:
    """A small grey disc with a bright spot, so every image is unique and viewable."""
    y, x = np.mgrid[:size, :size]
    r = np.hypot(x - size / 2, y - size / 2)
    img = np.where(r < size * 0.42, 900, 40).astype(np.uint16)
    sy, sx = 20 + (seed * 7) % 24, 20 + (seed * 13) % 24
    img[np.hypot(x - sx, y - sy) < 5] = 3000
    return img


def make_instance(exam: Exam, study_uid: str, series_uid: str, number: int) -> Dataset:
    meta = FileMetaDataset()
    meta.MediaStorageSOPClassUID = SOP_CLASS[exam.modality]
    meta.MediaStorageSOPInstanceUID = generate_uid()
    meta.TransferSyntaxUID = ExplicitVRLittleEndian
    meta.ImplementationClassUID = PYDICOM_IMPLEMENTATION_UID

    ds = Dataset()
    ds.file_meta = meta
    ds.SOPClassUID = meta.MediaStorageSOPClassUID
    ds.SOPInstanceUID = meta.MediaStorageSOPInstanceUID
    ds.PatientName = exam.name
    ds.PatientID = exam.patient_id
    ds.PatientBirthDate = exam.birth_date
    ds.PatientSex = exam.sex
    ds.StudyInstanceUID = study_uid
    ds.SeriesInstanceUID = series_uid
    ds.AccessionNumber = exam.accession
    ds.StudyDate = ds.SeriesDate = date.today().strftime("%Y%m%d")
    ds.StudyTime = "101500"
    ds.StudyDescription = exam.description
    ds.Modality = exam.modality
    ds.InstitutionName = "Midgard General Hospital (synthetic)"
    ds.StationName = f"MIDGARD_{exam.modality}"
    ds.SeriesNumber = 1
    ds.InstanceNumber = number

    px = _phantom(zlib.crc32(f"{exam.key}-{number}".encode()) % 97)
    ds.Rows, ds.Columns = px.shape
    ds.SamplesPerPixel = 1
    ds.PhotometricInterpretation = "MONOCHROME2"
    ds.BitsAllocated, ds.BitsStored, ds.HighBit, ds.PixelRepresentation = 16, 12, 11, 0
    ds.PixelData = px.tobytes()
    return ds


def forge(r: Realms) -> dict:
    """Create every exam's DICOM files and HL7 order in Midgard's outbox."""
    out = {"studies": 0, "instances": 0, "orders": 0}
    for i, exam in enumerate(EXAMS, start=1):
        if exam.has_order:
            msg = hl7.build_orm(control_id=f"MSG{i:04d}", patient_id=exam.patient_id, patient_name=exam.name,
                                birth_date=exam.birth_date, sex=exam.sex, accession=exam.accession,
                                procedure=exam.procedure, modality=exam.modality)
            p = r.midgard / "hl7" / f"{exam.accession}.hl7"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(msg, encoding="utf-8")
            out["orders"] += 1
        if exam.has_images:
            folder = r.midgard / "dicom" / exam.key
            folder.mkdir(parents=True, exist_ok=True)
            study_uid, series_uid = generate_uid(), generate_uid()
            for n in range(1, exam.images + 1):
                make_instance(exam, study_uid, series_uid, n).save_as(folder / f"{n:03d}.dcm", enforce_file_format=True)
                out["instances"] += 1
            out["studies"] += 1
    return out


def exams(late: bool | None = None) -> list[Exam]:
    return [e for e in EXAMS if late is None or e.late == late]


# ---- sending across Bifröst ------------------------------------------------------------


def send_orders(r: Realms, which: list[Exam], host: str, port: int) -> list[dict]:
    results = []
    for exam in which:
        p = r.midgard / "hl7" / f"{exam.accession}.hl7"
        if not p.exists():
            continue
        ack = hl7.parse(hl7.mllp_send(host, port, p.read_text(encoding="utf-8")))
        results.append({"accession": exam.accession, "ack": hl7.field(ack, "MSA", 1)})
    return results


def _scu(modalities: set[str]) -> AE:
    ae = AE(ae_title="MIDGARD_PACS")
    ae.add_requested_context(Verification)
    for m in modalities:
        ae.add_requested_context(SOP_CLASS[m], ExplicitVRLittleEndian)
    return ae


def echo(host: str, port: int) -> dict:
    """C-ECHO, the DICOM ping. Every PACS engineer's first troubleshooting step."""
    start = time.perf_counter()
    assoc = _scu(set()).associate(host, port, ae_title=AE_TITLE)
    if not assoc.is_established:
        return {"ok": False, "ms": None}
    status = assoc.send_c_echo()
    assoc.release()
    return {"ok": bool(status) and status.Status == 0x0000, "ms": round((time.perf_counter() - start) * 1000, 1)}


def send_studies(r: Realms, which: list[Exam], host: str, port: int) -> list[dict]:
    files = [(e, f) for e in which if e.has_images for f in sorted((r.midgard / "dicom" / e.key).glob("*.dcm"))]
    if not files:
        return []
    assoc = _scu({e.modality for e, _ in files}).associate(host, port, ae_title=AE_TITLE)
    if not assoc.is_established:
        raise ConnectionError(f"Could not open a DICOM association with {AE_TITLE}@{host}:{port}")
    results = []
    try:
        for exam, f in files:
            status = assoc.send_c_store(dcmread(f))
            results.append({"accession": exam.accession, "file": f.name,
                            "status": f"0x{status.Status:04X}" if status else "no response"})
    finally:
        assoc.release()
    return results
