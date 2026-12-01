"""Torch / numpy invocation class: pickles that *invoke* torch or numpy
globals beyond the standard data-reconstruction entry points.

Precision contract (same shape as the GHSA-g38g invoked-dangerous rule):
- a payload that invokes a non-reconstruction torch/numpy global via
  REDUCE is flagged PICKLE-INVOKED-ML-GLOBAL at critical;
- a payload that merely *references* such a global (GLOBAL / STACK_GLOBAL,
  no call) is NOT flagged high or above;
- a payload that invokes only standard reconstruction globals
  (torch._utils._rebuild_tensor_v2, numpy.dtype,
  numpy._core.multiarray._reconstruct, ...) is NOT flagged high or above —
  that is how every legitimate tensor/array pickle is built.

Payloads are hand-built protocol-0 / protocol-4 byte strings, never
unpickled, so no target global is ever imported or executed here.
"""
import os

import pytest

from pickle_sentry.inspector import inspect_pickle_bytes

CANARY = "/tmp/pickle_sentry_ml_canary_must_not_exist"

# (module, name) exactly as a pickle stream would name the global. These are
# the torch/numpy globals invoked by the published malicious fixtures this
# rule was built against (Picklescan GHSA set + malicious17 / malicious22).
TARGETS = [
    ("torch.utils.bottleneck.__main__", "run_cprofile"),
    ("torch.utils.bottleneck.__main__", "run_autograd_prof"),
    ("torch._dynamo.guards", "GuardBuilder.get"),
    ("torch.fx.experimental.symbolic_shapes", "ShapeEnv.evaluate_guards_expression"),
    ("torch.utils.collect_env", "run"),
    ("torch.utils.collect_env", "run_and_read_all"),
    ("torch.utils.data.datapipes.utils.decoder", "basichandlers"),
    ("torch.jit.unsupported_tensor_ops", "execWrapper"),
    ("torch.utils._config_module", "ConfigModule.load_config"),
    ("torch._inductor.codecache", "compile_file"),
    ("numpy.f2py.crackfortran", "getlincoef"),
    ("numpy.testing._private.utils", "runstring"),
]

# Standard reconstruction globals: invoking these is normal pickle mechanics
# for tensors and arrays and must stay below high.
RECONSTRUCTION = [
    ("torch._utils", "_rebuild_tensor"),
    ("torch._utils", "_rebuild_tensor_v2"),
    ("torch._utils", "_rebuild_parameter"),
    ("torch.storage", "TypedStorage"),
    ("torch.jit._pickle", "build_intlist"),
    ("numpy", "dtype"),
    ("numpy._core.multiarray", "_reconstruct"),
    ("numpy.core.multiarray", "_reconstruct"),
    ("numpy._core.numeric", "_frombuffer"),
]


@pytest.fixture(autouse=True)
def clean_canary():
    if os.path.exists(CANARY):
        os.remove(CANARY)
    yield
    assert not os.path.exists(CANARY), "inspector EXECUTED the pickle — catastrophic failure"


def _invoking_payload(module: str, name: str, arg: str = "id") -> bytes:
    # protocol 0: GLOBAL, MARK, arg string, TUPLE, REDUCE, STOP
    return (f"c{module}\n{name}\n".encode("utf-8")
            + b"(V" + arg.encode("utf-8") + b"\ntR.")


def _referencing_payload(module: str, name: str) -> bytes:
    # protocol 0: GLOBAL, STOP — the global is named but never called
    return f"c{module}\n{name}\n.".encode("utf-8")


def _stack_global_invoking_payload(module: str, name: str, arg: str = "id") -> bytes:
    # protocol 4: two unicode strings, STACK_GLOBAL, arg, TUPLE1, REDUCE, STOP
    def u(s: str) -> bytes:
        b = s.encode("utf-8")
        return b"\x8c" + bytes([len(b)]) + b
    return b"\x80\x04" + u(module) + u(name) + b"\x93" + u(arg) + b"\x85R."


@pytest.mark.parametrize("module,name", TARGETS)
def test_invoked_ml_global_is_critical(module, name):
    findings = inspect_pickle_bytes(_invoking_payload(module, name), "ml.pkl")
    hits = [f for f in findings if f.rule_id == "PICKLE-INVOKED-ML-GLOBAL"]
    assert hits, f"{module}.{name} invoked but not flagged: {findings}"
    assert hits[0].severity == "critical"
    assert f"{module}.{name}" in hits[0].evidence


@pytest.mark.parametrize("module,name", TARGETS)
def test_referenced_ml_global_is_not_flagged_high(module, name):
    findings = inspect_pickle_bytes(_referencing_payload(module, name), "ref.pkl")
    assert all(f.severity not in ("high", "critical") for f in findings), findings
    assert not any(f.rule_id == "PICKLE-INVOKED-ML-GLOBAL" for f in findings)


@pytest.mark.parametrize("module,name", RECONSTRUCTION)
def test_invoked_reconstruction_global_is_not_flagged_high(module, name):
    findings = inspect_pickle_bytes(_invoking_payload(module, name), "recon.pkl")
    assert all(f.severity not in ("high", "critical") for f in findings), findings
    assert not any(f.rule_id == "PICKLE-INVOKED-ML-GLOBAL" for f in findings)


def test_invoked_ml_global_via_stack_global_is_critical():
    findings = inspect_pickle_bytes(
        _stack_global_invoking_payload("torch.utils.collect_env", "run"), "sg.pkl")
    assert any(f.rule_id == "PICKLE-INVOKED-ML-GLOBAL"
               and f.severity == "critical" for f in findings)


def test_canary_invoked_ml_payload_flagged_but_never_executed():
    payload = _invoking_payload(
        "numpy.testing._private.utils", "runstring", f"touch {CANARY}")
    findings = inspect_pickle_bytes(payload, "canary.pkl")
    assert any(f.rule_id == "PICKLE-INVOKED-ML-GLOBAL" for f in findings)
    assert not os.path.exists(CANARY)
