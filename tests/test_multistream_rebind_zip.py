"""0.6.0 mechanisms: concatenated streams, BUILD module-rebinding, and
tolerant zip reading.

- Multi-stream: a pickle file can hold several concatenated streams; a
  scanner that stops at the first STOP waves the rest through. A benign
  first stream hiding a hostile second stream must be flagged, and the
  hostile stream must never be executed (canary).
- Module rebind: BUILD applied directly to a global (a module object)
  rewrites that module's attributes during unpickling — the
  sys-module-override shape. Legitimate pickles BUILD on instances they
  constructed, never on a bare global.
- Tolerant zip: archives whose central directory is damaged, whose CRCs
  are wrong, or whose entries are encrypted must not read as clean. The
  local-header walker extracts what it can (ignoring CRCs); what it
  cannot read is reported PICKLE-ARCHIVE-UNINSPECTABLE at high.

Payloads are hand-built byte strings or in-test generated archives; the
inspector never unpickles any of them.
"""
import io
import os
import pickle
import struct
import zipfile
import zlib

import pytest

from pickle_sentry.inspector import inspect_pickle_bytes

CANARY = "/tmp/pickle_sentry_060_canary_must_not_exist"


@pytest.fixture(autouse=True)
def clean_canary():
    if os.path.exists(CANARY):
        os.remove(CANARY)
    yield
    assert not os.path.exists(CANARY), "inspector EXECUTED the pickle — catastrophic failure"


def _rules(findings):
    return {(f.rule_id, f.severity) for f in findings}


def _max_sev(findings):
    order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    return max((order[f.severity] for f in findings), default=-1)


# --- multi-stream -----------------------------------------------------------

class _Evil:
    """A reduce payload that would run a shell command if ever unpickled.

    Only ever passed to pickle.dumps (which serialises the recipe without
    calling it) and to the inspector (which never unpickles).
    """

    def __reduce__(self):
        return (os.system, (f"touch {CANARY}",))


_BENIGN_STREAM = pickle.dumps(["a", "b", "c"], protocol=4)
_HOSTILE_STREAM = pickle.dumps(_Evil(), protocol=4)


def test_second_stream_payload_is_flagged():
    findings = inspect_pickle_bytes(_BENIGN_STREAM + _HOSTILE_STREAM, "x.pkl")
    assert ("PICKLE-DANGEROUS-REDUCE", "critical") in _rules(findings)


def test_first_stream_payload_still_flagged():
    findings = inspect_pickle_bytes(_HOSTILE_STREAM + _BENIGN_STREAM, "x.pkl")
    assert ("PICKLE-DANGEROUS-REDUCE", "critical") in _rules(findings)


def test_two_benign_streams_not_flagged():
    findings = inspect_pickle_bytes(_BENIGN_STREAM + _BENIGN_STREAM, "x.pkl")
    assert _max_sev(findings) < 2  # below high


def test_single_benign_stream_unchanged():
    findings = inspect_pickle_bytes(_BENIGN_STREAM, "x.pkl")
    assert _max_sev(findings) < 2


# --- module rebind ----------------------------------------------------------

def _rebind_payload(bound_value: bytes) -> bytes:
    # module object via STACK_GLOBAL; EMPTY_DICT; key 'attr'; value; SETITEM;
    # BUILD; STOP — the sys-module-override skeleton.
    return (b"\x80\x04"
            + b"\x8c\x05torch\x8c\x06_utils\x93"          # the module object
            + b"}\x8c\x04attr" + bound_value + b"s"        # {'attr': value}
            + b"b.")                                       # BUILD, STOP


def test_module_rebind_with_eval_is_critical():
    payload = _rebind_payload(b"\x8c\x04eval")
    findings = inspect_pickle_bytes(payload, "x.pkl")
    assert ("PICKLE-MODULE-REBIND", "critical") in _rules(findings)


def test_module_rebind_innocuous_is_high():
    payload = _rebind_payload(b"\x8c\x05hello")
    findings = inspect_pickle_bytes(payload, "x.pkl")
    assert ("PICKLE-MODULE-REBIND", "high") in _rules(findings)


class _Stateful:
    def __init__(self):
        self.x = 1

    def __setstate__(self, state):
        self.__dict__.update(state)


def test_build_on_constructed_instance_not_flagged():
    payload = pickle.dumps(_Stateful(), protocol=4)
    assert b"b" in payload  # the stream really does contain a BUILD opcode
    findings = inspect_pickle_bytes(payload, "x.pkl")
    assert not any(r == "PICKLE-MODULE-REBIND" for r, _s in _rules(findings))


# --- tolerant zip -----------------------------------------------------------

_HOSTILE_PKL = _HOSTILE_STREAM


def _zip_with(payload: bytes, name: str = "data.pkl") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, payload)
    return buf.getvalue()


def test_zip_bad_crc_still_caught():
    blob = bytearray(_zip_with(_HOSTILE_PKL))
    # Corrupt the CRC in the local header (offset 14) and the central
    # directory (PK\x01\x02 + 16).
    blob[14] ^= 0xFF
    cd = blob.find(b"PK\x01\x02")
    assert cd > 0
    blob[cd + 16] ^= 0xFF
    findings = inspect_pickle_bytes(bytes(blob), "x.zip")
    assert ("PICKLE-DANGEROUS-REDUCE", "critical") in _rules(findings)


def test_zip_destroyed_central_directory_still_caught():
    blob = bytearray(_zip_with(_HOSTILE_PKL))
    cd = blob.find(b"PK\x01\x02")
    assert cd > 0
    for i in range(cd, len(blob)):
        blob[i] = 0
    findings = inspect_pickle_bytes(bytes(blob), "x.zip")
    assert ("PICKLE-DANGEROUS-REDUCE", "critical") in _rules(findings)


def test_zip_encrypted_entry_is_uninspectable_not_clean():
    # Hand-built local header with the encryption flag set, method 8.
    name = b"data.pkl"
    header = struct.pack(
        "<IHHHHHIIIHH", 0x04034B50, 20, 0x1, 8, 0, 0, 0, 0, 0, len(name), 0)
    blob = header + name + b"\xde\xad\xbe\xef" * 8
    findings = inspect_pickle_bytes(blob, "x.zip")
    assert ("PICKLE-ARCHIVE-UNINSPECTABLE", "high") in _rules(findings)


def test_zip_encrypted_non_pickle_entry_not_flagged():
    # A password-protected text file is unremarkable: the uninspectable
    # rule covers pickle-bearing entries only.
    name = b"notes.txt"
    header = struct.pack(
        "<IHHHHHIIIHH", 0x04034B50, 20, 0x1, 8, 0, 0, 0, 0, 0, len(name), 0)
    blob = header + name + b"\xde\xad\xbe\xef" * 8
    findings = inspect_pickle_bytes(blob, "x.zip")
    assert not any(r == "PICKLE-ARCHIVE-UNINSPECTABLE" for r, _s in _rules(findings))
    assert _max_sev(findings) < 2


def test_plain_zip_still_caught_via_central_directory():
    findings = inspect_pickle_bytes(_zip_with(_HOSTILE_PKL), "x.zip")
    assert ("PICKLE-DANGEROUS-REDUCE", "critical") in _rules(findings)


def test_benign_zip_not_flagged():
    blob = _zip_with(pickle.dumps({"w": [1, 2, 3]}, protocol=4), "data.pkl")
    findings = inspect_pickle_bytes(blob, "x.zip")
    assert _max_sev(findings) < 2


def test_raw_deflate_roundtrip_helper_is_real():
    # Guards the walker tests above: the deflate payload zipfile writes is
    # genuinely raw-deflate readable head-first (what the walker relies on).
    blob = _zip_with(b"hello", "a.txt")
    start = 30 + len("a.txt")
    out = zlib.decompressobj(-15).decompress(blob[start:])
    assert out == b"hello"
