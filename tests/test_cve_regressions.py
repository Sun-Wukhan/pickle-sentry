"""CVE regression tests: two published unsafe-deserialization flaws whose
payload shapes pickle-sentry must flag on inspection.

- CVE-2026-140281 (GPT-SoVITS through 20250606v2pro, CWE-502): the
  api.py /set_model endpoint loads an attacker-chosen checkpoint path
  with torch.load(..., weights_only=False). A crafted checkpoint is a
  torch zip whose archive/data.pkl stream is the payload; reproduced
  here as a zip holding a data.pkl stream that invokes os.system via
  REDUCE (the classic __reduce__ exploit shape).
- CVE-2026-138118 (HyperSpy 1.4.0 before 2.6.0, CWE-502,
  GHSA-j975-x368-3hrr): a stored-model dictionary in an .hspy / .zspy
  file carries a component _class_dump value holding cloudpickle
  bytes, and restoring the model runs cloudpickle.loads() on those
  bytes. Reproduced here as a stored-model style dict pickle whose
  _class_dump value is a bytes constant that is itself a pickle stream
  invoking os.system via REDUCE (the nested-pickle shape).

Payloads are hand-built byte strings, never unpickled, so no payload
global is ever imported or executed here.
"""
import io
import os
import zipfile

import pytest

from pickle_sentry.inspector import inspect_pickle_bytes

CANARY = "/tmp/pickle_sentry_cve_canary_must_not_exist"


@pytest.fixture(autouse=True)
def clean_canary():
    if os.path.exists(CANARY):
        os.remove(CANARY)
    yield
    assert not os.path.exists(CANARY), "inspector EXECUTED the pickle: catastrophic failure"


def _reduce_system_payload(command: str) -> bytes:
    # protocol 2: PROTO, GLOBAL os system, SHORT_BINUNICODE arg, TUPLE1,
    # REDUCE, STOP: the stream a __reduce__ returning (os.system, (cmd,))
    # produces, and the shape both CVE payloads reduce to.
    cmd = command.encode("utf-8")
    return (b"\x80\x02cos\nsystem\n"
            + b"\x8c" + bytes([len(cmd)]) + cmd
            + b"\x85R.")


def _gpt_sovits_checkpoint(command: str) -> bytes:
    # A torch checkpoint is a zip; torch.load reads archive/data.pkl.
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("archive/data.pkl", _reduce_system_payload(command))
        zf.writestr("archive/version", "3")
    return zbuf.getvalue()


def _hyperspy_stored_model(command: str) -> bytes:
    # protocol 4 dict pickle: {"_class_dump": <embedded pickle bytes>}.
    # The bytes constant is the cloudpickle stream HyperSpy would hand
    # to cloudpickle.loads() when the model is restored.
    inner = _reduce_system_payload(command)
    key = b"_class_dump"
    return (b"\x80\x04}"                            # PROTO 4, EMPTY_DICT
            + b"\x8c" + bytes([len(key)]) + key     # SHORT_BINUNICODE key
            + b"C" + bytes([len(inner)]) + inner   # SHORT_BINBYTES value
            + b"s.")                                # SETITEM, STOP


def test_cve_2026_140281_gpt_sovits_checkpoint_is_critical():
    findings = inspect_pickle_bytes(_gpt_sovits_checkpoint("id"), "gpt_model.pth")
    hits = [f for f in findings if f.rule_id == "PICKLE-DANGEROUS-REDUCE"]
    assert hits, f"CVE-2026-140281 payload not flagged: {findings}"
    assert hits[0].severity == "critical"
    assert "os.system" in hits[0].evidence
    assert "!archive/data.pkl" in hits[0].path


def test_cve_2026_138118_hyperspy_class_dump_is_critical():
    findings = inspect_pickle_bytes(_hyperspy_stored_model("id"), "model.hspy")
    hits = [f for f in findings if f.rule_id == "PICKLE-DANGEROUS-REDUCE"]
    assert hits, f"CVE-2026-138118 payload not flagged: {findings}"
    assert hits[0].severity == "critical"
    assert "os.system" in hits[0].evidence
    assert "nested" in hits[0].message


def test_cve_payloads_flagged_but_never_executed():
    for blob, name in ((_gpt_sovits_checkpoint(f"touch {CANARY}"), "gpt_model.pth"),
                       (_hyperspy_stored_model(f"touch {CANARY}"), "model.hspy")):
        findings = inspect_pickle_bytes(blob, name)
        assert any(f.rule_id == "PICKLE-DANGEROUS-REDUCE"
                   and f.severity == "critical" for f in findings), findings
    assert not os.path.exists(CANARY)
