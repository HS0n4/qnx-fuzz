#!/usr/bin/env python3
"""
target_cli.py - Registry-backed CLI for target metadata, setup and runs.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import hashlib
from pathlib import Path

from oracle_common import OracleFinding
from targets import TARGETS, get_target_spec


ROOT = Path(__file__).parent.resolve()


def iter_specs(targets: list[str] | None):
    names = targets or sorted(TARGETS)
    return [get_target_spec(name) for name in names]


def load_artifact_context(path: Path) -> tuple[dict | None, Path]:
    if path.suffix == ".json":
        manifest = json.loads(path.read_text())
        input_path = Path(manifest["input_path"])
        return manifest, input_path

    manifest_candidates = [
        path.parent / f"{path.name}.json",
        path.with_suffix(".json"),
    ]
    for manifest_path in manifest_candidates:
        if manifest_path.is_file():
            return json.loads(manifest_path.read_text()), path
    return None, path


def infer_target_mode(args, manifest: dict | None):
    target = args.target or (manifest.get("target") if manifest else None)
    mode = args.mode or (manifest.get("mode") if manifest else None)
    if not target or not mode:
        raise SystemExit("target/mode required when manifest is unavailable")
    return target, mode


def execute_input(target: str, mode: str, data: bytes):
    spec = get_target_spec(target)
    harness = spec.load_harness_cls()(mode=mode)
    harness.setup()
    try:
        harness.run(data)
        return {
            "ok": True,
            "exception_type": None,
            "message": "",
            "finding": None,
        }
    except Exception as exc:
        finding = None
        if isinstance(exc, OracleFinding):
            finding = {
                "kind": exc.finding.kind,
                "title": exc.finding.title,
                "detail": exc.finding.detail,
            }
        return {
            "ok": False,
            "exception_type": type(exc).__name__,
            "message": str(exc),
            "finding": finding,
        }


def matches_expected(result: dict, manifest: dict | None, *, kind: str | None):
    if kind == "ok":
        return result["ok"]
    if kind == "crash":
        return (not result["ok"]) and result["finding"] is None
    if kind == "finding":
        return (not result["ok"]) and result["finding"] is not None

    if manifest is None:
        return not result["ok"]

    expected_kind = manifest.get("artifact_kind")
    if expected_kind == "finding":
        expected_finding = manifest.get("finding", {})
        return (
            not result["ok"] and
            result["finding"] is not None and
            result["finding"]["title"] == expected_finding.get("title")
        )
    if expected_kind == "crash":
        return (
            not result["ok"] and
            result["finding"] is None and
            result["exception_type"] == manifest.get("exception_type")
        )
    return result["ok"]


def cmd_list_targets(_args) -> int:
    for name in sorted(TARGETS):
        print(name)
    return 0


def cmd_describe(args) -> int:
    spec = get_target_spec(args.target)
    values = {
        "name": spec.name,
        "corpus_dir": str(spec.corpus_dir(ROOT)),
        "crashes_dir": str(spec.crashes_dir(ROOT)),
        "findings_dir": str(spec.findings_dir(ROOT)),
        "generator_script": str(spec.generator_path(ROOT)),
        "binary_env_var": spec.binary_env_var,
        "binary_path": str(spec.binary_path(ROOT)),
        "default_mode": spec.default_mode,
        "allowed_modes": ",".join(spec.allowed_modes),
    }
    if args.field:
        print(values[args.field])
        return 0

    for key in (
        "name",
        "binary_path",
        "corpus_dir",
        "crashes_dir",
        "findings_dir",
        "generator_script",
        "default_mode",
        "allowed_modes",
    ):
        print(f"{key}={values[key]}")
    return 0


def cmd_verify_binaries(args) -> int:
    ok = True
    for spec in iter_specs(args.targets):
        binary = spec.binary_path(ROOT)
        if not binary.is_file():
            print(f"ERROR {spec.name}: missing binary {binary}")
            ok = False
            continue
        print(f"OK {spec.name}: {binary}")
    return 0 if ok else 1


def cmd_generate_corpora(args) -> int:
    for spec in iter_specs(args.targets):
        print(f"[*] Generating corpus for {spec.name}...")
        subprocess.run([sys.executable, str(spec.generator_path(ROOT))], check=True)
    return 0


def cmd_run(args) -> int:
    spec = get_target_spec(args.target)
    corpus_dir = spec.corpus_dir(ROOT)
    crashes_dir = spec.crashes_dir(ROOT)
    findings_dir = spec.findings_dir(ROOT)
    binary = spec.binary_path(ROOT)
    mode = args.mode or spec.default_mode
    jobs = args.jobs

    if not binary.is_file():
        print(f"[!] Target binary not found: {binary}")
        return 1

    if not corpus_dir.is_dir() or not any(corpus_dir.iterdir()):
        print(f"[!] Corpus empty for {spec.name}. Generating seeds...")
        subprocess.run([sys.executable, str(spec.generator_path(ROOT))], check=True)

    crashes_dir.mkdir(parents=True, exist_ok=True)
    findings_dir.mkdir(parents=True, exist_ok=True)

    corpus_count = sum(1 for p in corpus_dir.iterdir() if p.is_file())
    print("=== QNX Unicorn Fuzzer ===")
    print(f"  Target  : {spec.name}")
    print(f"  Binary  : {binary}")
    print(f"  Corpus  : {corpus_dir} ({corpus_count} seeds)")
    print(f"  Crashes : {crashes_dir}")
    print(f"  Findings: {findings_dir}")
    print(f"  Mode    : {mode}")
    print(f"  Jobs    : {jobs}")
    print()

    cmd = [
        sys.executable,
        str(ROOT / "fuzz_standalone.py"),
        "--target", spec.name,
        "--mode", mode,
        "--jobs", str(jobs),
    ]
    return subprocess.run(cmd).returncode


def cmd_afl_run(args) -> int:
    spec = get_target_spec(args.target)
    corpus_dir = spec.corpus_dir(ROOT)
    findings_dir = Path(args.output).resolve() if args.output else spec.findings_dir(ROOT)
    mode = args.mode or spec.default_mode
    harness_script = spec.harness_script_path(ROOT)
    use_unicornafl = args.driver == "unicornafl"

    if use_unicornafl:
        harness_script = ROOT / f"harness_{spec.name}_unicornafl.py"
        if not harness_script.is_file():
            print(f"unicornafl driver not available for {spec.name}", file=sys.stderr)
            return 1

    if not corpus_dir.is_dir() or not any(corpus_dir.iterdir()):
        print(f"[!] Corpus empty for {spec.name}. Generating seeds...")
        subprocess.run([sys.executable, str(spec.generator_path(ROOT))], check=True)

    findings_dir.mkdir(parents=True, exist_ok=True)

    env = dict(os.environ)
    env.setdefault("AFL_SKIP_BIN_CHECK", "1")
    env.setdefault("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES", "1")
    env.setdefault("AFL_SKIP_CPUFREQ", "1")
    if not use_unicornafl:
        env.setdefault("AFL_NO_FORKSRV", "1")

    cmd = [
        args.afl_bin,
        "-i", str(corpus_dir),
        "-o", str(findings_dir),
        "-t", str(args.timeout),
    ]
    if use_unicornafl:
        cmd.append("-U")
    if args.extra_afl_args:
        cmd.extend(args.extra_afl_args)
    cmd.extend([
        "--",
        sys.executable,
        str(harness_script),
        "--mode",
        mode,
    ])
    if not use_unicornafl:
        cmd.insert(-2, "@@")

    print("=== AFL++ Unicorn Coverage Run ===")
    print(f"  Target   : {spec.name}")
    print(f"  Harness  : {harness_script}")
    print(f"  Driver   : {args.driver}")
    print(f"  Corpus   : {corpus_dir}")
    print(f"  Output   : {findings_dir}")
    print(f"  Mode     : {mode}")
    print(f"  Timeout  : {args.timeout}")
    print(f"  AFL Bin  : {args.afl_bin}")
    print()

    return subprocess.run(cmd, env=env).returncode


def cmd_replay(args) -> int:
    manifest, input_path = load_artifact_context(Path(args.artifact).resolve())
    target, mode = infer_target_mode(args, manifest)
    data = input_path.read_bytes()
    result = execute_input(target, mode, data)

    print(f"target={target}")
    print(f"mode={mode}")
    print(f"input={input_path}")
    print(f"ok={result['ok']}")
    if not result["ok"]:
        print(f"exception_type={result['exception_type']}")
        print(f"message={result['message']}")
    if result["finding"]:
        print(f"finding_title={result['finding']['title']}")
        print(f"finding_kind={result['finding']['kind']}")
    return 0 if result["ok"] else 1


def minimize_bytes(data: bytes, predicate) -> bytes:
    current = data
    changed = True
    while changed and len(current) > 1:
        changed = False
        chunk = max(1, len(current) // 2)
        while chunk >= 1:
            i = 0
            while i < len(current):
                candidate = current[:i] + current[i + chunk:]
                if candidate and predicate(candidate):
                    current = candidate
                    changed = True
                    i = 0
                    continue
                i += chunk
            if changed:
                break
            chunk //= 2
    return current


def cmd_minimize(args) -> int:
    manifest, input_path = load_artifact_context(Path(args.artifact).resolve())
    target, mode = infer_target_mode(args, manifest)
    original = input_path.read_bytes()

    def predicate(candidate: bytes) -> bool:
        return matches_expected(
            execute_input(target, mode, candidate),
            manifest,
            kind=args.kind,
        )

    if not predicate(original):
        print("input no longer reproduces expected outcome; refusing to minimize", file=sys.stderr)
        return 1

    minimized = minimize_bytes(original, predicate)
    out_path = Path(args.output).resolve() if args.output else input_path.with_name(
        input_path.stem + ".min" + input_path.suffix
    )
    out_path.write_bytes(minimized)

    manifest_out = out_path.parent / f"{out_path.name}.json"
    result = execute_input(target, mode, minimized)
    out_manifest = {
        "artifact_kind": "finding" if result["finding"] else ("ok" if result["ok"] else "crash"),
        "target": target,
        "mode": mode,
        "input_md5": hashlib.md5(minimized).hexdigest()[:8],
        "input_path": str(out_path),
        "source_artifact": str(input_path),
        "minimized_from_bytes": len(original),
        "minimized_to_bytes": len(minimized),
        "exception_type": result["exception_type"],
        "message": result["message"],
    }
    if result["finding"]:
        out_manifest["finding"] = result["finding"]
    manifest_out.write_text(json.dumps(out_manifest, indent=2, sort_keys=True) + "\n")

    print(f"target={target}")
    print(f"mode={mode}")
    print(f"input={input_path}")
    print(f"output={out_path}")
    print(f"bytes_before={len(original)}")
    print(f"bytes_after={len(minimized)}")
    return 0


def build_parser():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("list-targets")
    p.set_defaults(func=cmd_list_targets)

    p = sub.add_parser("describe")
    p.add_argument("target", choices=sorted(TARGETS))
    p.add_argument(
        "--field",
        choices=(
            "name",
            "binary_path",
            "corpus_dir",
            "crashes_dir",
            "findings_dir",
            "generator_script",
            "binary_env_var",
            "default_mode",
            "allowed_modes",
        ),
    )
    p.set_defaults(func=cmd_describe)

    p = sub.add_parser("verify-binaries")
    p.add_argument("targets", nargs="*", choices=sorted(TARGETS))
    p.set_defaults(func=cmd_verify_binaries)

    p = sub.add_parser("generate-corpora")
    p.add_argument("targets", nargs="*", choices=sorted(TARGETS))
    p.set_defaults(func=cmd_generate_corpora)

    p = sub.add_parser("run")
    p.add_argument("target", choices=sorted(TARGETS))
    p.add_argument("--mode")
    p.add_argument("--jobs", type=int, default=4)
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("afl-run")
    p.add_argument("target", choices=sorted(TARGETS))
    p.add_argument("--mode")
    p.add_argument("--output")
    p.add_argument("--driver", choices=("classic", "unicornafl"), default="classic")
    p.add_argument("--timeout", type=int, default=10000)
    p.add_argument("--afl-bin", default="afl-fuzz")
    p.add_argument("extra_afl_args", nargs="*")
    p.set_defaults(func=cmd_afl_run)

    p = sub.add_parser("replay")
    p.add_argument("artifact")
    p.add_argument("--target", choices=sorted(TARGETS))
    p.add_argument("--mode")
    p.set_defaults(func=cmd_replay)

    p = sub.add_parser("minimize")
    p.add_argument("artifact")
    p.add_argument("--target", choices=sorted(TARGETS))
    p.add_argument("--mode")
    p.add_argument("--output")
    p.add_argument("--kind", choices=("crash", "finding", "ok"))
    p.set_defaults(func=cmd_minimize)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
