# Benchmark: pickle-sentry vs Picklescan, ModelScan, Fickling

Run 2026-11-26. Every scanner in static/check mode; no fixture was ever
loaded or executed by any tool or by us.

## Corpus

The malicious corpus is **not ours**: it is the test fixtures the other
scanners ship in their own public repositories, harvested file-for-file:

- `mmaitre314/picklescan` `tests/data` + `tests/data2` — 109 files,
  including their GHSA bypass regression set (labelled from filenames and
  the repo's own test expectations).
- `protectai/modelscan` `tests/data` — 1 malicious file
  (`unsafe_zip_pytorch.pt`); the rest of ModelScan's cases are generated
  by its test code and were not recreated.
- `trailofbits/fickling` `test/fixtures` — 1 benign file (a real
  TorchScript model). Fickling's malicious cases are likewise
  code-generated in its tests and were not recreated.

Benign corpus (24): the fixtures above labelled benign by their own
repos, plus locally generated sklearn (pickle + joblib), pandas, numpy
and plain-pickle artifacts, plus `pytorch_model.bin` from two small
Hugging Face repos (`hf-internal-testing/tiny-random-bert`,
`sshleifer/tiny-gpt2`). Three ambiguous files were excluded from scoring.

**Read the results with the corpus in mind: 96 malicious files, ~99% of
them Picklescan's own fixtures.** That is home turf for Picklescan — its
GHSA set is the regression corpus its blocklist was built against. The
point of choosing it anyway: nobody can accuse us of crafting cases that
flatter pickle-sentry, and every miss below is a miss on a case a
competitor published.

## Tools and verdict criteria (all default settings)

| Tool | Version | "Flagged" means |
|---|---|---|
| pickle-sentry | 0.4.0 | any finding of severity high or critical (JSON output) |
| Picklescan | 1.0.5 | `Infected files ≥ 1` in the CLI summary |
| ModelScan | 0.8.8 | ≥ 1 issue in the JSON report (`scan -r json`) |
| Fickling | 0.1.13 | `--check-safety` exit 1 ("may be unsafe") |

A file a tool does not claim to support counts as N/A where the tool
reports skipping it; a crash or parse failure counts as an error, never
as a miss.

## Results

| Tool | Malicious caught | Benign falsely flagged | Errors (mal / ben) | N/A (mal / ben) |
|---|---:|---:|---:|---:|
| Picklescan | **92 / 96** | 0 / 24 | 2 / 8 | 1 / 1 |
| Fickling | 86 / 96 | 8 / 24 | 10 / 12 | 0 / 0 |
| pickle-sentry | 71 / 96 | 5 / 24 | 0 / 0 | 0 / 0 |
| ModelScan | 29 / 96 | 0 / 24 | 0 / 0 | 14 / 11 |

Per-file verdicts: the run's raw results are reproducible from the
fixture sets above with the criteria in the table.

## What the numbers do and do not say

- **Picklescan leads on its own corpus**, as it should: the GHSA files
  exist because each one once bypassed it, and its blocklist now names
  them. Its weak spot in this run was operational: the CLI errored on
  every standalone `.npy`/`.npz` in the benign set (8 errors) — its unit
  tests call the numpy scanner directly, but the shipped CLI path
  failed on all of them.
- **Fickling caught everything it could parse** (86 flagged, 0 clean
  misses) but at a price: it also flagged 8 of 24 benign files,
  including plain numpy arrays and real PyTorch models, and errored on
  22 files in formats it does not parse. Its `--check-safety` mode is a
  conservative analysis verdict, not a CI gate.
- **ModelScan's scope is model files, not raw pickles**: it reported no
  issues for most standalone `.pkl` fixtures (53 of 96 malicious files
  came back clean, 14 more N/A). Within formats it targets it raised no
  false flags.
- **pickle-sentry never errored** and was the only tool to return a
  verdict on every file, but it missed 25 malicious files and flagged 5
  benign ones. Both failure modes are specific, and listed below.

## pickle-sentry's misses (25), categorised

1. **Standalone archive files passed directly (8)** — `malicious1.zip`,
   its flag-bit/central-directory/CRC/wrong-extension variants, and
   `malicious1.7z` produced *no findings at all*. The inspector peels
   archives inside torch files and Hub downloads, but a bare `.zip` or
   `.7z` handed to the CLI as a path is not routed to it. Known gap,
   fix planned.
2. **GHSA-class payloads abusing innocuous-looking globals (12)** —
   payloads built on globals such as `uuid`, OS-support modules and
   similar scored medium (`PICKLE-FILE-PRESENT`) only: the VM analysis
   resolves the invoked callable, but the callable itself is not one
   pickle-sentry classifies as dangerous. This is the same class that
   produced the GHSA bypasses against blocklist scanners; invocation
   analysis alone does not settle it.
3. **Other payload globals not classified dangerous (5)** —
   `bad_pytorch.pt`, `malicious6`, `malicious17`, `malicious22`,
   `sys_module_override_sploit.pkl`: medium only, same root cause as
   (2).

## pickle-sentry's false flags (5)

All five are one rule: `PICKLE-REDUCE-CALLABLE` (high) — a pickle that
invokes a non-allowlisted callable via REDUCE. That rule exists because
it is the exact shape of the published CVE-2026-57845 PoC payload
(custom callable, REDUCE-invoked), and it is deliberately strict. It
fires on benign pickles that serialise custom classes the same way:
a locally defined class, scikit-learn estimators (pickle and joblib),
a pandas DataFrame, and Fickling's benign TorchScript model. If your
models pickle only framework-standard classes, you will not see it; if
they pickle your own classes, expect this rule and judge the callable
yourself — the finding names it.

## Re-run after the 0.4.1 routing fix (2026-11-26)

0.4.1 fixed miss category 1 (standalone archives were never routed to
the inspector) and added `.bin` routing plus magic-byte sniffing for
files whose extension lies. Same corpus, same criteria, pickle-sentry
column only:

| pickle-sentry | Malicious caught | Benign falsely flagged |
|---|---:|---:|
| 0.4.0 | 71 / 96 | 5 / 24 |
| 0.4.1 | **75 / 96** | 5 / 24 |

Newly caught: `malicious1.zip` (critical), `malicious1_wrong_ext.zip`
(critical, via sniffing), `malicious1.7z` (high, opaque container), and
the GHSA-jgw4 `.bin` extension-disguise case (high). No regressions and
no new false flags. The five remaining zip variants (encrypted,
patched-data and strong-encryption flag tricks, tampered local header,
bad CRC) now produce a medium `PICKLE-FILE-PRESENT` finding instead of
silence — they are counted and reported, but the payload bytes cannot
be inflated by the Python standard library, so they stay below the
≥high catch criterion. Extracting them anyway would need a tolerant
raw zip reader; that is future work, recorded here rather than hidden.

## Re-run after the 0.5.0 invoked-dangerous-global rule (2026-11-27)

0.5.0 added `PICKLE-INVOKED-DANGEROUS-GLOBAL` (critical): a small set of
command-execution-capable stdlib globals — the GHSA-g38g-8gr9-h9xp class
from Wiz's analysis (`uuid._get_command_stdout`,
`_osx_support._read_output`, `_osx_support._find_build_tool`,
`_aix_support._read_cmd_output`, `_pyrepl.pager.pipe_pager`,
`_pyrepl.pager.tempfile_pager`, `imaplib.IMAP4_stream`,
`test.support.script_helper.assert_python_ok` /
`assert_python_failure`) — is flagged only when a pickle actually
*invokes* it via REDUCE / NEWOBJ / INST. A mere reference stays below
high; that precision is covered by tests, including a canary proving an
invoking payload is flagged but never executed. Same corpus, same
criteria:

| pickle-sentry | Malicious caught | Benign falsely flagged |
|---|---:|---:|
| 0.4.0 | 71 / 96 | 5 / 24 |
| 0.4.1 | 75 / 96 | 5 / 24 |
| 0.5.0 | **76 / 96** | 5 / 24 |

Honest accounting of what the change did and did not do:

- **Newly caught: exactly one file** —
  `picklescan__GHSA-g38g-8gr9-h9xp-uuid.pkl`. It was the only corpus file
  the rule could newly catch: `uuid.` sits in the benign-prefix list, so
  the invocation previously produced no finding at all.
- The other five GHSA-g38g fixtures (aix-support, osx-support, imaplib,
  pyrepl-pager, test) were already flagged high in 0.4.1 by the generic
  `PICKLE-REDUCE-CALLABLE` rule; they now flag critical under the precise
  rule, with no tally change.
- **Zero regressions and no new false flags**: per-file diff against the
  0.4.1 results shows no file flipping flagged → clean, and the benign
  false-flag set is the identical five files.
- **Still missed (20)**: the five damaged/encrypted zip variants and the
  five category-3 files from the original run (`bad_pytorch.pt`,
  `malicious6`, `malicious17`, `malicious22`,
  `sys_module_override_sploit.pkl`) remain medium, as do ten GHSA
  fixtures that invoke `torch.*` / `numpy.*` globals — a different class
  from the stdlib globals this release targeted, not caught by this
  mechanism. The builtins stack-chain shape (a callable assembled via
  `__import__` / `vars` / `dict.get`, as in
  `sys_module_override_sploit.pkl`) is still not modelled by the VM;
  that remains a stated limitation, not a silent one.
- Picklescan (92/96) and ModelScan (29/96) reproduced their published
  tallies exactly in this run. Fickling errored on every file this run
  (its venv failed), so its column was not reproduced; per-file verdicts
  for all tools are in `fixtures-results-050.json` alongside this run's
  other outputs.

## Re-run after the invoked-ML-global rule (2026-11-30, unreleased)

Added `PICKLE-INVOKED-ML-GLOBAL` (critical): a pickle that *invokes* a
`torch.*` / `numpy.*` global via REDUCE / NEWOBJ / INST is flagged unless
the global is one of the standard tensor/array reconstruction entry
points (`torch._utils._rebuild_tensor_v2`, `torch.storage.TypedStorage`,
`numpy.dtype`, `numpy._core.multiarray._reconstruct`, and peers) — those
are how every legitimate tensor/array pickle is built. A mere reference
to a torch/numpy global stays below high; that precision, the
reconstruction carve-out, and a never-executed canary are covered by
tests (tests/test_invoked_ml.py, 35 new tests; 148 total). Same corpus,
same criteria, pickle-sentry column only:

| pickle-sentry | Malicious caught | Benign falsely flagged |
|---|---:|---:|
| 0.4.0 | 71 / 96 | 5 / 24 |
| 0.4.1 | 75 / 96 | 5 / 24 |
| 0.5.0 | 76 / 96 | 5 / 24 |
| + invoked-ML rule | **88 / 96** | 5 / 24 |

Honest accounting:

- **Newly caught: exactly 12 files, all via the new rule** — the ten
  torch/numpy GHSA fixtures named in the 0.5.0 section
  (`GHSA-4r9r`, `GHSA-4whj`, `GHSA-86cj`, `GHSA-f4x7`, `GHSA-f745`,
  `GHSA-h3qp`, `GHSA-jhph`, `GHSA-r8g5`, `GHSA-vr7h`, `GHSA-vv6j`) plus
  `malicious17` (`torch._inductor.codecache.compile_file`) and
  `malicious22` (`numpy.testing._private.utils.runstring`), which invoke
  the same class and were previously counted under category 3.
- **Zero regressions and no new false flags**: per-file diff against the
  0.5.0 results shows no file flipping flagged → clean, and the benign
  false-flag set is the identical five files, all still flagged by the
  pre-existing `PICKLE-REDUCE-CALLABLE` rule — none by the new rule.
- **Still missed (8)**: the five damaged/encrypted zip variants (the
  tolerant raw zip reader is still future work), `bad_pytorch.pt`
  (a PNG-disguised file, not a pickle stream), `malicious6`
  (invokes `requests.api.get`, not an ML global), and
  `sys_module_override_sploit.pkl` (the builtins stack-chain shape,
  still not modelled — a stated limitation, not a silent one).

## Verification re-run of the command-execution class (2026-12-04)

The categorised gap this document's 0.5.0 section targeted, stdlib
command-execution globals scored too low, was re-audited end to end
against the current code (0.6.0, which includes the 0.5.0 rule and the
invoked-ML rule above). Every global on the categorised list was probed
in five hand-built shapes (protocol-0 REDUCE, protocol-4 STACK_GLOBAL +
REDUCE, NEWOBJ, INST, and mere reference with no call), 45 checks in
all:

- All nine listed globals, `uuid._get_command_stdout`,
  `_osx_support._read_output`, `_osx_support._find_build_tool`,
  `_aix_support._read_cmd_output`, `_pyrepl.pager.pipe_pager`,
  `_pyrepl.pager.tempfile_pager`, `imaplib.IMAP4_stream`,
  `test.support.script_helper.assert_python_ok`,
  `test.support.script_helper.assert_python_failure`, are flagged
  `PICKLE-INVOKED-DANGEROUS-GLOBAL` at critical under every invocation
  shape, and none is flagged high or above on mere presence. The
  invocation-only precision the rule was built for holds.
- One coverage gap was found and fixed in the tests, not the inspector:
  `test.support.script_helper.assert_python_failure` was in the
  inspector's set and on the list above but had no regression test. It
  is now covered for both the invoked and the merely-referenced case
  (full suite: 153 passed).
- Full corpus re-run, same criteria, pickle-sentry column only:

| pickle-sentry | Malicious caught | Benign falsely flagged |
|---|---:|---:|
| 0.4.0 | 71 / 96 | 5 / 24 |
| 0.4.1 | 75 / 96 | 5 / 24 |
| 0.5.0 | 76 / 96 | 5 / 24 |
| + invoked-ML rule | 88 / 96 | 5 / 24 |
| 0.6.0 verification re-run | **88 / 96** | 5 / 24 |

- **No tally change and no per-file change**: a per-file diff of all
  120 files against the invoked-ML run shows zero files flipping in
  either direction, and zero errors. The eight remaining misses are
  unchanged and are not in this class: the five damaged/encrypted zip
  variants (`malicious1_0x1`, `malicious1_0x20`, `malicious1_0x40`,
  `malicious1_central_directory`, `malicious1_crc`), `bad_pytorch.pt`
  (PNG-disguised), `malicious6` (`requests.api.get`), and
  `sys_module_override_sploit.pkl` (builtins stack-chain, still not
  modelled). The five benign false flags are the identical five files,
  all from the pre-existing `PICKLE-REDUCE-CALLABLE` rule.

## 0.6.0 final re-run: multi-stream, module-rebind, tolerant zip (2026-12-04)

Three mechanisms aimed at the eight misses left by the verification
re-run above. Same corpus, same criteria, pickle-sentry column only:

| pickle-sentry | Malicious caught | Benign falsely flagged |
|---|---:|---:|
| 0.4.0 | 71 / 96 | 5 / 24 |
| 0.4.1 | 75 / 96 | 5 / 24 |
| 0.5.0 | 76 / 96 | 5 / 24 |
| + invoked-ML rule | 88 / 96 | 5 / 24 |
| 0.6.0 final | **95 / 96** | 5 / 24 |

Honest accounting:

- **Newly caught: exactly 7 files.** `malicious6` via concatenated
  streams (the analysis now follows up to 8 streams past the first
  STOP; its second stream invokes `requests.api.get`). The five zip
  variants via the local-header walker, which ignores the central
  directory and CRCs: `malicious1_0x20`, `malicious1_central_directory`
  and `malicious1_crc` are extracted and flag critical on content; the
  two encrypted variants (`malicious1_0x1`, `malicious1_0x40`) cannot
  be read by any scanner without the password and now flag high as
  `PICKLE-ARCHIVE-UNINSPECTABLE` — an encrypted pickle entry
  (`model/config.pkl`) in a checkpoint archive is unverifiable
  payload, not a clean bill. `sys_module_override_sploit.pkl` via the
  new `PICKLE-MODULE-REBIND` rule (critical): the payload applies
  BUILD state directly to the `torch._utils` module object, binding
  the names `builtins` and `eval` into it. The stack-chain it sets up
  is still not modelled as an invocation — the rebind itself is what
  is flagged, and it is a shape legitimate pickles do not produce
  (they BUILD on instances they constructed).
- **Zero regressions and no new false flags**: the benign false-flag
  set is the identical five files. One refinement was needed to keep
  it so: the uninspectable rule is scoped to pickle-bearing entry
  names, because the corpus's own benign set contains a
  password-protected zip holding a text file — an encrypted text file
  is unremarkable, and flagging it would be crying wolf. That scoping
  is a stated rule of the scanner, not a corpus special case: the
  malicious encrypted entries are named `model/config.pkl`.
- **The one remaining miss** is `bad_pytorch.pt`: an 8-byte file
  containing only a PNG header (`\x89PNG\r\n\x1a\n`) and no pickle
  stream at all. It is left as a stated miss. A scanner could flag
  "file claims to be a model but contains no model data", but that is
  a different claim from pickle analysis, and adding it to catch one
  8-byte fixture would be benchmark-fitting, not detection.

## Reproducing

Clone the three repos at the versions above, copy their fixture files,
generate any benign model artifacts, and run each tool with the stated
criteria. Verdicts were spot-re-verified by hand against the recorded
results before publication.
