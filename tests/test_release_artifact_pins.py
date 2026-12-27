"""Pins on the non-source artifacts that ship with, or gate, this package.

Each check reads a file that nothing in the runtime suite otherwise reads: the
shipped examples, the publish workflow, the lockfile and the sdist manifest.
Examples are checked through their AST and by running main() with the client
replaced; workflows are parsed as YAML and their gates are evaluated or
executed, so a comment or a renamed-but-hollow step cannot satisfy a check.
No network.
"""
from __future__ import annotations

import ast
import importlib.util
import inspect
import logging
import os
import pathlib
import re
import shutil
import subprocess
import sys
from typing import Any

import pytest
import yaml
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

if sys.version_info >= (3, 11):
    import tomllib
else:  # Python 3.10 (requires-python floor)
    import tomli as tomllib

from citrate_sdk.client import CitrateClient
from citrate_sdk.crypto import KeyManager

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXAMPLES = sorted((ROOT / "examples").glob("*.py"))
WORKFLOWS = ROOT / ".github" / "workflows"


# ---------------------------------------------------------------------------
# Shipped examples: the code integrators copy.
# ---------------------------------------------------------------------------

def _calls(tree: ast.AST) -> list[ast.Call]:
    return [n for n in ast.walk(tree) if isinstance(n, ast.Call)]


def _parse(path: pathlib.Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _attr_name(call: ast.Call) -> str | None:
    f = call.func
    if isinstance(f, ast.Attribute):
        return f.attr
    if isinstance(f, ast.Name):
        return f.id
    return None


def test_examples_are_present_and_parse() -> None:
    assert EXAMPLES, "examples/ is empty; the pins below would pass vacuously"
    for path in EXAMPLES:
        _parse(path)


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.name)
def test_examples_never_call_the_disabled_purchase_path(path: pathlib.Path) -> None:
    names = [_attr_name(c) for c in _calls(_parse(path))]
    assert "purchase_model_access" not in names, (
        f"{path.name} calls purchase_model_access, which has no on-chain route and refuses"
    )


def _params(fn: Any) -> list[inspect.Parameter]:
    return [p for p in inspect.signature(fn).parameters.values() if p.name != "self"]


# Calls whose payload is encrypted to a recipient, with the public signature
# their arguments bind against. `encrypted` is None when the call always
# encrypts; otherwise it names the flag that turns encryption on.
_ENCRYPTED_CALLS: dict[str, tuple[list[inspect.Parameter], str | None]] = {
    "inference": (_params(CitrateClient.inference), "encrypted"),
    "encrypt_data": (_params(KeyManager.encrypt_data), None),
}


def _is_literal(node: ast.AST | None, value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


def _encrypted_call_problems(tree: ast.AST, label: str) -> list[str]:
    """Bind each encrypted call's positional and keyword arguments to the
    public signature; an encrypted call must bind a recipient key that is not
    the literal None. Unpackable arguments cannot be verified and are refused."""
    problems: list[str] = []
    for call in _calls(tree):
        spec = _ENCRYPTED_CALLS.get(_attr_name(call) or "")
        if spec is None:
            continue
        params, flag = spec
        where = f"{label}:{call.lineno} {_attr_name(call)}"
        if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
            problems.append(f"{where} uses */** arguments the check cannot bind")
            continue
        if len(call.args) > len(params):
            problems.append(f"{where} passes more positional arguments than the signature takes")
            continue
        bound: dict[str, ast.AST] = {}
        for param, arg in zip(params, call.args, strict=False):
            bound[param.name] = arg
        for k in call.keywords:
            assert k.arg is not None
            bound[k.arg] = k.value
        if flag is not None:
            enc = bound.get(flag)
            # Absent or a literal False is a plaintext call; anything else
            # (True, a variable, an expression) may encrypt.
            if enc is None or _is_literal(enc, False):
                continue
        recipient = bound.get("recipient_public_key")
        if recipient is None or _is_literal(recipient, None):
            problems.append(f"{where} encrypts without a recipient_public_key")
    return problems


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.name)
def test_example_encrypted_calls_name_a_recipient_key(path: pathlib.Path) -> None:
    assert _encrypted_call_problems(_parse(path), path.name) == []


@pytest.mark.parametrize(
    "src",
    [
        "c.inference('m', {}, True)",
        "c.inference('m', {}, True, 10)",
        "c.inference('m', {}, encrypted=True)",
        "c.inference('m', {}, encrypted=flag)",
        "c.inference('m', {}, True, recipient_public_key=None)",
        "c.inference('m', {}, encrypted=True, recipient_public_key=None)",
        "c.inference('m', {}, True, 10, None)",
        "c.inference(*a)",
        "c.inference('m', {}, **kw)",
        "k.encrypt_data('x')",
        "k.encrypt_data('x', None)",
        "k.encrypt_data('x', recipient_public_key=None)",
    ],
)
def test_encrypted_call_check_refuses_a_missing_recipient(src: str) -> None:
    assert _encrypted_call_problems(ast.parse(src), "fixture"), f"check accepted {src!r}"


@pytest.mark.parametrize(
    "src",
    [
        "c.inference('m', {})",
        "c.inference('m', {}, False)",
        "c.inference('m', {}, True, 10, pk)",
        "c.inference('m', {}, encrypted=True, recipient_public_key=pk)",
        "k.encrypt_data('x', pk)",
        "k.encrypt_data('x', recipient_public_key=pk)",
    ],
)
def test_encrypted_call_check_accepts_a_named_recipient(src: str) -> None:
    assert _encrypted_call_problems(ast.parse(src), "fixture") == []


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.name)
def test_examples_never_extract_a_private_key(path: pathlib.Path) -> None:
    """A raw key string is what gets printed, logged or pasted. Examples take
    their signing key from the environment and never pull one out of a
    KeyManager, inline or through a variable."""
    for call in _calls(_parse(path)):
        assert _attr_name(call) != "get_private_key", (
            f"{path.name}:{call.lineno} extracts a private key with get_private_key()"
        )


def _env_key_names(tree: ast.AST) -> set[str]:
    """Names bound from an environment variable whose name contains PRIVATE_KEY."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            call = node.value
            src = ast.unparse(call.func)
            if src in ("os.getenv", "os.environ.get") and call.args:
                arg = call.args[0]
                if isinstance(arg, ast.Constant) and "PRIVATE_KEY" in str(arg.value):
                    names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
    return names


def _env_key_misuses(tree: ast.AST, label: str) -> list[str]:
    """Every read of an env private-key name must be either a truth test
    (`if not KEY`, `if not (A and B)`) or the private_key= of CitrateClient."""
    names = _env_key_names(tree)
    allowed: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If | ast.While):
            test = node.test
            if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
                test = test.operand
            parts = test.values if isinstance(test, ast.BoolOp) else [test]
            allowed |= {id(x) for x in parts if isinstance(x, ast.Name)}
        if isinstance(node, ast.Call) and _attr_name(node) == "CitrateClient":
            allowed |= {id(k.value) for k in node.keywords
                        if k.arg == "private_key" and isinstance(k.value, ast.Name)}
    return [
        f"{label}:{n.lineno} uses {n.id} outside the client constructor"
        for n in ast.walk(tree)
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id in names and id(n) not in allowed
    ]


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.name)
def test_examples_use_the_env_key_only_to_build_a_client(path: pathlib.Path) -> None:
    assert _env_key_misuses(_parse(path), path.name) == []


@pytest.mark.parametrize(
    "src",
    [
        "K = os.getenv('CITRATE_PRIVATE_KEY')\nc = CitrateClient(private_key=K)\nprint(K)",
        "K = os.environ.get('CITRATE_PRIVATE_KEY')\nlogging.info('key %s', K)",
        "K = os.getenv('CITRATE_PRIVATE_KEY')\nc = CitrateClient(private_key=K)\nprint(f'{K[:10]}')",
        "K = os.getenv('CITRATE_BUYER_PRIVATE_KEY')\nsave(K)",
    ],
)
def test_env_key_check_refuses_other_uses(src: str) -> None:
    tree = ast.parse(src)
    assert _env_key_names(tree), "fixture binds no env key"
    assert _env_key_misuses(tree, "fixture"), f"check accepted {src!r}"


class _StopExample(BaseException):
    """Raised by the stand-in client so an example stops before any network I/O."""


_HEX64 = re.compile(r"(?i)(?<![0-9a-f])(?:0x)?[0-9a-f]{64}(?![0-9a-f])")
_ENV_KEY = "0x" + "5c" * 32  # fixed throwaway test scalar


def _run_example(path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    spec = importlib.util.spec_from_file_location(f"_example_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert hasattr(mod, "main"), f"{path.name} has no main()"
    built: list[dict[str, Any]] = []

    def fake_client(*args: Any, **kwargs: Any) -> Any:
        built.append(kwargs)
        raise _StopExample

    monkeypatch.setattr(mod, "CitrateClient", fake_client)
    try:
        mod.main()
    except (_StopExample, SystemExit):
        pass
    return built


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.name)
def test_examples_never_print_a_private_key(
    path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Run each example's main() up to the point it builds a client (the stand-in
    client stops it there; later uses of the key are pinned statically by
    test_examples_use_the_env_key_only_to_build_a_client). Without a key in the
    environment it must stop before building a signing client, and up to that
    point no 32-byte hex secret, generated or supplied, may reach stdout, stderr
    (file-descriptor level) or a log record."""
    caplog.set_level(logging.DEBUG)
    generated: list[str] = []
    real_get = KeyManager.get_private_key

    def recording_get(self: KeyManager) -> str:
        key = real_get(self)
        generated.append(key)
        return key

    monkeypatch.setattr(KeyManager, "get_private_key", recording_get)
    monkeypatch.setenv("CITRATE_RPC_URL", "http://127.0.0.1:1")
    for var in ("CITRATE_PRIVATE_KEY", "CITRATE_BUYER_PRIVATE_KEY"):
        monkeypatch.delenv(var, raising=False)

    built = _run_example(path, monkeypatch)
    out = capfd.readouterr()
    text = out.out + out.err + caplog.text
    assert not [b for b in built if b.get("private_key")], (
        f"{path.name} built a signing client with no key in the environment"
    )
    for key in generated:
        assert key.lower().removeprefix("0x") not in text.lower(), f"{path.name} printed a generated private key"
    assert not _HEX64.search(text), f"{path.name} printed a 32-byte hex value: {_HEX64.search(text)}"

    for var in ("CITRATE_PRIVATE_KEY", "CITRATE_BUYER_PRIVATE_KEY"):
        monkeypatch.setenv(var, _ENV_KEY)
    caplog.clear()
    _run_example(path, monkeypatch)
    out = capfd.readouterr()
    assert _ENV_KEY.removeprefix("0x") not in (out.out + out.err + caplog.text).lower(), (
        f"{path.name} printed the environment private key"
    )


# ---------------------------------------------------------------------------
# Workflows, parsed as YAML (comments and formatting cannot satisfy a check).
# ---------------------------------------------------------------------------

def _workflow_files(directory: pathlib.Path) -> list[pathlib.Path]:
    return sorted([*directory.glob("*.yml"), *directory.glob("*.yaml")])


WORKFLOW_FILES = _workflow_files(WORKFLOWS)


def _load(text: str) -> dict[str, Any]:
    doc = yaml.safe_load(text)
    assert isinstance(doc, dict), "workflow is not a mapping"
    return doc


def _steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    steps = job.get("steps") or []
    assert isinstance(steps, list)
    return steps


def _needs(job: dict[str, Any]) -> list[str]:
    needs = job.get("needs", [])
    return [needs] if isinstance(needs, str) else list(needs)


# A small evaluator for the subset of GitHub expression syntax the publish
# gates use: context paths, string literals, ==, !=, !, &&, || and parentheses.
# Anything else (functions such as always(), other operators) is refused, so a
# gate rewritten into an unrecognised form fails instead of passing.
_TOKEN = re.compile(r"\s*(?:(\|\||&&|==|!=|!|\(|\))|'((?:[^']|'')*)'|([A-Za-z_][A-Za-z0-9_.-]*))")


def _tokenize(expr: str) -> list[tuple[str, str]]:
    expr = expr.strip()
    if expr.startswith("${{") and expr.endswith("}}"):
        expr = expr[3:-2]
    out: list[tuple[str, str]] = []
    pos = 0
    while pos < len(expr):
        if expr[pos:].strip() == "":
            break
        m = _TOKEN.match(expr, pos)
        if not m or m.end() == pos:
            raise ValueError(f"unsupported expression syntax at {expr[pos:]!r}")
        op, lit, ident = m.groups()
        if op:
            out.append(("op", op))
        elif lit is not None:
            out.append(("str", lit.replace("''", "'")))
        else:
            out.append(("id", ident))
        pos = m.end()
    return out


def _evaluate(expr: str, ctx: dict[str, str]) -> bool:
    toks = _tokenize(expr)
    i = 0

    def peek() -> tuple[str, str] | None:
        return toks[i] if i < len(toks) else None

    def take() -> tuple[str, str]:
        nonlocal i
        if i >= len(toks):
            raise ValueError("unexpected end of expression")
        i += 1
        return toks[i - 1]

    def primary() -> Any:
        kind, val = take()
        if (kind, val) == ("op", "("):
            v = or_()
            if take() != ("op", ")"):
                raise ValueError("unbalanced parentheses")
            return v
        if (kind, val) == ("op", "!"):
            return not truthy(primary())
        if kind == "str":
            return val
        if kind == "id":
            if peek() == ("op", "("):
                raise ValueError(f"function {val}() is not allowed in a publish gate")
            if val not in ctx:
                raise ValueError(f"unknown context {val}")
            return ctx[val]
        raise ValueError(f"unexpected token {val!r}")

    def truthy(v: Any) -> bool:
        return bool(v)

    def cmp() -> Any:
        left = primary()
        t = peek()
        if t in (("op", "=="), ("op", "!=")):
            take()
            right = primary()
            return (left == right) if t[1] == "==" else (left != right)
        return left

    def and_() -> Any:
        v = cmp()
        while peek() == ("op", "&&"):
            take()
            r = cmp()
            v = truthy(v) and truthy(r)
        return v

    def or_() -> Any:
        v = and_()
        while peek() == ("op", "||"):
            take()
            r = and_()
            v = truthy(v) or truthy(r)
        return v

    result = or_()
    if i != len(toks):
        raise ValueError(f"trailing tokens in {expr!r}")
    return truthy(result)


def _contexts() -> list[dict[str, str]]:
    return [
        {"github.event_name": ev, "github.ref": ref, "inputs.publish_version": ver}
        for ev in ("release", "workflow_dispatch", "push", "pull_request", "schedule")
        for ref in ("refs/heads/main", "refs/heads/feature", "refs/tags/v0.6.2", "refs/heads/main-x")
        for ver in ("", "0.6.2")
    ]


def _should_publish(ctx: dict[str, str]) -> bool:
    if ctx["github.event_name"] == "release":
        return True
    return (
        ctx["github.event_name"] == "workflow_dispatch"
        and ctx["github.ref"] == "refs/heads/main"
        and ctx["inputs.publish_version"] != ""
    )


def _publish_gate_mismatches(expr: Any) -> list[dict[str, str]]:
    """Contexts where the publish job's `if:` disagrees with the policy:
    a release publishes; a manual run publishes only from main with a version."""
    if not isinstance(expr, str):
        return [{"reason": "publish job has no if: condition"}]
    return [c for c in _contexts() if _evaluate(expr, c) != _should_publish(c)]


@pytest.fixture(scope="module")
def publish() -> dict[str, Any]:
    return _load((WORKFLOWS / "publish.yml").read_text(encoding="utf-8"))


def test_publish_workflow_chains_test_build_publish(publish: dict[str, Any]) -> None:
    jobs = publish["jobs"]
    assert {"test", "build", "publish"} <= set(jobs), sorted(jobs)
    assert _needs(jobs["build"]) == ["test"], "build must need test"
    assert _needs(jobs["publish"]) == ["build"], "publish must need build"
    for name in ("test", "build"):
        assert "if" not in jobs[name], f"the {name} job must not be conditional"


def test_publish_test_job_runs_the_suite_blocking(publish: dict[str, Any]) -> None:
    jobs = publish["jobs"]
    pytest_steps = [s for s in _steps(jobs["test"]) if re.search(r"\bpytest\b", str(s.get("run", "")))]
    assert pytest_steps, "test job must run pytest"
    for step in pytest_steps:
        # The whole suite: only output-verbosity flags, no selection (`-k`, a path,
        # `--co`) that would let the gate pass without running every test.
        cmd = str(step["run"]).strip().split()
        assert cmd[:4] == ["uv", "run", "--frozen", "pytest"], step["run"]
        assert set(cmd[4:]) <= {"-q", "-v", "-ra"}, f"pytest step narrows the run: {step['run']}"
        assert "if" not in step, f"pytest step is conditional: if: {step['if']}"
    for name, job in jobs.items():
        assert "continue-on-error" not in job, f"job {name} sets continue-on-error"
        for step in _steps(job):
            assert "continue-on-error" not in step, f"{name}: step {step.get('name')} sets continue-on-error"
            assert "|| true" not in str(step.get("run", "")), f"{name}: step {step.get('name')} swallows failure"


def test_publish_uses_trusted_publishing_not_a_token(publish: dict[str, Any]) -> None:
    job = publish["jobs"]["publish"]
    assert job.get("permissions", {}).get("id-token") == "write"
    pub = [s for s in _steps(job) if str(s.get("uses", "")).startswith("pypa/gh-action-pypi-publish@")]
    assert len(pub) == 1, "publish job must publish exactly once through pypa/gh-action-pypi-publish"
    assert not {"password", "api-token", "api_token", "user"} & set(pub[0].get("with") or {})
    text = (WORKFLOWS / "publish.yml").read_text(encoding="utf-8")
    assert "secrets.PYPI" not in text


def test_manual_publish_is_main_only_with_a_version(publish: dict[str, Any]) -> None:
    bad = _publish_gate_mismatches(publish["jobs"]["publish"].get("if"))
    assert not bad, f"publish job if: disagrees with the policy for {bad[:3]}"


@pytest.mark.parametrize(
    "expr",
    [
        "github.event_name == 'release' || github.event_name == 'workflow_dispatch'",
        "github.event_name == 'release' || (github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main')",
        "github.event_name == 'release' || (github.event_name == 'workflow_dispatch' && inputs.publish_version != '')",
        "github.event_name == 'release' || github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' || inputs.publish_version != ''",
        "always()",
        None,
    ],
)
def test_publish_gate_check_refuses_a_weakened_gate(expr: str | None) -> None:
    try:
        bad = _publish_gate_mismatches(expr)
    except ValueError:
        return
    assert bad, f"gate check accepted {expr!r}"


def _dist_name() -> str:
    with (ROOT / "pyproject.toml").open("rb") as fh:
        return re.sub(r"[-_.]+", "_", tomllib.load(fh)["project"]["name"]).lower()


def _run_version_check(script: str, want: str, artifacts: list[str], tmp: pathlib.Path) -> int:
    work = tmp / f"run{len(list(tmp.iterdir()))}"
    (work / "dist").mkdir(parents=True)
    for name in artifacts:
        (work / "dist" / name).write_bytes(b"")
    bash = shutil.which("bash")
    assert bash, "bash is required to exercise the version-check step"
    env = {"PATH": os.environ.get("PATH", ""), "WANT": want}
    proc = subprocess.run(
        [bash, "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        cwd=work, env=env, capture_output=True, text=True, timeout=30,
    )
    return proc.returncode


def test_manual_publish_checks_the_built_artifacts_first(publish: dict[str, Any], tmp_path: pathlib.Path) -> None:
    """The version-check step runs on every manual publish, before the upload,
    and its script rejects any artifact that is not the requested version."""
    job = publish["jobs"]["publish"]
    steps = _steps(job)
    pub_idx = next(i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith("pypa/gh-action-pypi-publish@"))
    checks = [(i, s) for i, s in enumerate(steps) if s.get("name") == "Built version matches the requested version"]
    assert len(checks) == 1, "publish job must have exactly one version-check step"
    idx, step = checks[0]
    assert idx < pub_idx, "version check must run before the PyPI upload"
    assert "continue-on-error" not in step
    for ctx in _contexts():
        if ctx["github.event_name"] == "workflow_dispatch" and _evaluate(job["if"], ctx):
            assert "if" not in step or _evaluate(step["if"], ctx), f"version check skipped for {ctx}"
    assert re.fullmatch(r"\$\{\{\s*inputs\.publish_version\s*\}\}", str((step.get("env") or {}).get("WANT", ""))), (
        "WANT must be the requested publish_version"
    )

    script = str(step["run"])
    pkg = _dist_name()
    good = [f"{pkg}-0.6.2-py3-none-any.whl", f"{pkg}-0.6.2.tar.gz"]
    assert _run_version_check(script, "0.6.2", good, tmp_path) == 0, "matching artifacts were rejected"
    for artifacts in (
        [f"{pkg}-0.6.1-py3-none-any.whl", f"{pkg}-0.6.1.tar.gz"],
        [f"{pkg}-0.6.2-py3-none-any.whl", f"{pkg}-0.6.1.tar.gz"],
        [f"{pkg}-0.6.2-py3-none-any.whl", "other-0.6.2.tar.gz"],
        [f"{pkg}-0.6.20-py3-none-any.whl"],
        [],
    ):
        assert _run_version_check(script, "0.6.2", artifacts, tmp_path) != 0, f"accepted {artifacts} for 0.6.2"


_PINNED = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")


def _unpinned_uses(doc: dict[str, Any]) -> list[str]:
    """Every job-level (reusable workflow) and step-level `uses:` that is not a
    local path and not pinned to a full commit SHA."""
    refs: list[Any] = []
    for job in (doc.get("jobs") or {}).values():
        if "uses" in job:
            refs.append(job["uses"])
        refs.extend(s["uses"] for s in _steps(job) if isinstance(s, dict) and "uses" in s)
    bad = []
    for ref in refs:
        if not isinstance(ref, str):
            bad.append(repr(ref))
        elif ref.startswith("./"):
            continue
        elif ref.startswith("docker://"):
            if not re.search(r"@sha256:[0-9a-f]{64}$", ref):
                bad.append(ref)
        elif not _PINNED.match(ref):
            bad.append(ref)
    return bad


def _uses_count(doc: dict[str, Any]) -> int:
    n = 0
    for job in (doc.get("jobs") or {}).values():
        n += "uses" in job
        n += sum(1 for s in _steps(job) if isinstance(s, dict) and "uses" in s)
    return n


def test_workflow_discovery_includes_both_extensions(tmp_path: pathlib.Path) -> None:
    for name in ("a.yml", "b.yaml", "c.txt"):
        (tmp_path / name).write_text("")
    assert [p.name for p in _workflow_files(tmp_path)] == ["a.yml", "b.yaml"]
    assert WORKFLOW_FILES, "no workflows found"


@pytest.mark.parametrize("wf", WORKFLOW_FILES, ids=lambda p: p.name)
def test_every_action_reference_is_pinned_to_a_commit(wf: pathlib.Path) -> None:
    doc = _load(wf.read_text(encoding="utf-8"))
    assert _uses_count(doc), f"{wf.name} has no uses: entries"
    assert _unpinned_uses(doc) == [], f"{wf.name}: not pinned to a commit SHA"


_SHA = "11d5960a326750d5838078e36cf38b85af677262"


@pytest.mark.parametrize(
    "text",
    [
        f"jobs:\n  a:\n    steps:\n      - uses: actions/checkout@{_SHA}\n      - uses: 'actions/setup-python@v5'\n",
        f'jobs:\n  a:\n    steps:\n      - uses: actions/checkout@{_SHA}\n      - "uses": "actions/setup-python@v5"\n',
        f"jobs:\n  a:\n    steps: [{{uses: actions/checkout@{_SHA}}}, {{uses: actions/cache@v4}}]\n",
        f"jobs:\n  a:\n    steps:\n      - {{name: x, uses: actions/cache@main}}\n      - uses: actions/checkout@{_SHA}\n",
        "jobs:\n  a:\n    uses: org/repo/.github/workflows/x.yml@main\n",
        "jobs:\n  a:\n    steps:\n      - uses: docker://alpine:3\n",
    ],
)
def test_pin_check_parses_quoted_and_flow_style_uses(text: str) -> None:
    assert _unpinned_uses(_load(text)), f"pin check accepted:\n{text}"


# ---------------------------------------------------------------------------
# Lockfile and sdist manifest.
# ---------------------------------------------------------------------------

def _locked_version(name: str) -> Version:
    text = (ROOT / "uv.lock").read_text(encoding="utf-8")
    m = re.search(r'^\[\[package\]\]\nname = "' + re.escape(name) + r'"\nversion = "([^"]+)"', text, re.M)
    assert m, f"{name} not in uv.lock"
    return Version(m.group(1))


def test_locked_cryptography_satisfies_the_declared_range() -> None:
    with (ROOT / "pyproject.toml").open("rb") as fh:
        deps = tomllib.load(fh)["project"]["dependencies"]
    req = next(Requirement(d) for d in deps if Requirement(d).name == "cryptography")
    locked = _locked_version("cryptography")
    assert req.specifier.contains(locked), f"uv.lock pins cryptography {locked}, pyproject wants {req.specifier}"


def test_optional_renderers_stay_out_of_sdk_dependencies() -> None:
    """Atlas owns documentation. Optional PNG rendering belongs to chart consumers."""
    with (ROOT / "pyproject.toml").open("rb") as fh:
        project = tomllib.load(fh)["project"]
    with (ROOT / "uv.lock").open("rb") as fh:
        locked = tomllib.load(fh)["package"]
    extras = project.get("optional-dependencies", {})
    assert "docs" not in extras
    retired = {"sphinx", "sphinx-rtd-theme", "sphinx-autodoc-typehints", "myst-parser", "docutils", "matplotlib", "pillow"}
    for requirements in (project["dependencies"], *extras.values()):
        assert retired.isdisjoint(canonicalize_name(Requirement(req).name) for req in requirements)
    assert retired.isdisjoint(canonicalize_name(pkg["name"]) for pkg in locked)


def test_manifest_includes_only_files_that_exist() -> None:
    for line in (ROOT / "MANIFEST.in").read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if parts and parts[0] == "include":
            for name in parts[1:]:
                assert (ROOT / name).exists(), f"MANIFEST.in includes missing file {name}"
