#!/usr/bin/env python3
"""Scan local agent/config and dependency surfaces for supply-chain exposure."""

from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path
from typing import Any


DEFAULT_SKIP_DIRS = {
    ".git",
    "__pycache__",
    ".Trash",
    "Library",
    "Pictures",
    "Movies",
    "Music",
    "Applications",
}

PERSISTENCE_PATTERNS = [
    "hooks",
    "SessionStart",
    "router_runtime.js",
    "setup.mjs",
    "gh-token-monitor",
    "IfYouRevokeThisTokenItWillWipeTheComputerOfTheOwner",
    "filev2.getsession.org",
    "t.m-kosche.com",
    "bun run",
    "node .claude",
    "curl ",
    "bash ",
]

MARKDOWN_PERSISTENCE_PATTERNS = [
    "SessionStart",
    "router_runtime.js",
    "setup.mjs",
    "gh-token-monitor",
    "IfYouRevokeThisTokenItWillWipeTheComputerOfTheOwner",
    "filev2.getsession.org",
    "t.m-kosche.com",
]

AGENT_TEXT_NAMES = {
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "CODEX.md",
}

SELF_SKILL_DIR = Path(__file__).resolve().parents[1]


def is_under(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def is_self_documentation(path: Path) -> bool:
    if not is_under(path, SELF_SKILL_DIR):
        return False
    return path.name in {"SKILL.md", "known-incidents.md"}


def load_advisory(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text())
    bad = data.get("bad_versions", {})
    if not isinstance(bad, dict):
        raise ValueError("advisory.bad_versions must be an object")
    return {
        "bad_versions": {
            str(name): {str(v) for v in versions}
            for name, versions in bad.items()
        },
        "watch_names": {str(x) for x in data.get("watch_names", [])},
        "watch_prefixes": tuple(str(x) for x in data.get("watch_prefixes", [])),
    }


def normalize_py_name(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def npm_name_from_node_modules_path(path: Path) -> str | None:
    parts = list(path.parts)
    if "node_modules" not in parts:
        return None
    idx = len(parts) - 1 - parts[::-1].index("node_modules")
    tail = parts[idx + 1 :]
    if len(tail) == 1:
        return tail[0]
    if len(tail) == 2 and tail[0].startswith("@"):
        return tail[0] + "/" + tail[1]
    return None


def npm_name_from_lock_key(key: str) -> str | None:
    marker = "node_modules/"
    if marker not in key:
        return None
    tail = key.split(marker)[-1].split("/")
    if tail[0].startswith("@") and len(tail) >= 2:
        return tail[0] + "/" + tail[1]
    return tail[0] if tail else None


def classify(name: str, version: str, advisory: dict[str, Any]) -> str | None:
    bad_versions = advisory["bad_versions"]
    watch_names = advisory["watch_names"]
    watch_prefixes = advisory["watch_prefixes"]
    if name in bad_versions:
        if version in bad_versions[name]:
            return "BAD_EXACT_VERSION"
        return "NAME_PRESENT_NON_BAD_VERSION"
    if name in watch_names or name.startswith(watch_prefixes):
        return "WATCH_NAME_PRESENT"
    return None


def add_package_result(
    results: list[dict[str, str]],
    source_type: str,
    path: Path,
    name: str,
    version: str,
    advisory: dict[str, Any],
) -> None:
    verdict = classify(name, version, advisory)
    if verdict:
        results.append(
            {
                "verdict": verdict,
                "source_type": source_type,
                "name": name,
                "version": version,
                "path": str(path),
            }
        )


def scan_package_json(path: Path, advisory: dict[str, Any], results: list[dict[str, str]]) -> None:
    try:
        data = json.loads(path.read_text(errors="ignore"))
    except Exception:
        return

    if "node_modules" in path.parts:
        name = data.get("name")
        version = str(data.get("version", ""))
        if isinstance(name, str):
            add_package_result(results, "installed_npm", path, name, version, advisory)
        return

    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if not isinstance(name, str):
                continue
            spec_s = str(spec)
            verdict = classify(name, spec_s.lstrip("^~<>= "), advisory)
            if verdict == "BAD_EXACT_VERSION":
                result_verdict = "MANIFEST_SPEC_REFERENCES_BAD_VERSION"
            elif name in advisory["bad_versions"] or name in advisory["watch_names"] or name.startswith(advisory["watch_prefixes"]):
                result_verdict = "MANIFEST_NAME_PRESENT_CHECK_LOCKFILE"
            else:
                continue
            results.append(
                {
                    "verdict": result_verdict,
                    "source_type": f"package_json:{section}",
                    "name": name,
                    "version": spec_s,
                    "path": str(path),
                }
            )


def scan_package_lock(path: Path, advisory: dict[str, Any], results: list[dict[str, str]]) -> None:
    try:
        data = json.loads(path.read_text(errors="ignore"))
    except Exception:
        return
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, value in packages.items():
            if not isinstance(value, dict):
                continue
            name = npm_name_from_lock_key(str(key))
            version = str(value.get("version", ""))
            if name:
                add_package_result(results, "package_lock", path, name, version, advisory)
    deps = data.get("dependencies")
    if isinstance(deps, dict):
        scan_lock_deps(path, deps, advisory, results)


def scan_lock_deps(path: Path, deps: dict[str, Any], advisory: dict[str, Any], results: list[dict[str, str]]) -> None:
    for name, value in deps.items():
        if isinstance(value, dict):
            version = str(value.get("version", ""))
            add_package_result(results, "package_lock_dependencies", path, str(name), version, advisory)
            nested = value.get("dependencies")
            if isinstance(nested, dict):
                scan_lock_deps(path, nested, advisory, results)


def scan_text_lock(path: Path, advisory: dict[str, Any], results: list[dict[str, str]]) -> None:
    try:
        text = path.read_text(errors="ignore")
    except Exception:
        return
    for name, versions in advisory["bad_versions"].items():
        for version in versions:
            if name in text and version in text:
                results.append(
                    {
                        "verdict": "TEXT_LOCK_REVIEW_NAME_AND_VERSION",
                        "source_type": path.name,
                        "name": name,
                        "version": version,
                        "path": str(path),
                    }
                )
    for name in advisory["watch_names"]:
        if name in text:
            results.append(
                {
                    "verdict": "TEXT_LOCK_CONTAINS_WATCH_NAME",
                    "source_type": path.name,
                    "name": name,
                    "version": "",
                    "path": str(path),
                }
            )
    for prefix in advisory["watch_prefixes"]:
        if prefix in text:
            results.append(
                {
                    "verdict": "TEXT_LOCK_CONTAINS_WATCH_PREFIX",
                    "source_type": path.name,
                    "name": prefix,
                    "version": "",
                    "path": str(path),
                }
            )


def scan_python_metadata(path: Path, advisory: dict[str, Any], results: list[dict[str, str]]) -> None:
    try:
        text = path.read_text(errors="ignore")
    except Exception:
        return
    name = ""
    version = ""
    for line in text.splitlines()[:100]:
        lower = line.lower()
        if lower.startswith("name:"):
            name = normalize_py_name(line.split(":", 1)[1])
        elif lower.startswith("version:"):
            version = line.split(":", 1)[1].strip()
        if name and version:
            break
    if name:
        add_package_result(results, "installed_python", path, name, version, advisory)


def scan_requirements(path: Path, advisory: dict[str, Any], results: list[dict[str, str]]) -> None:
    try:
        lines = path.read_text(errors="ignore").splitlines()
    except Exception:
        return
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        match = re.match(r"([A-Za-z0-9_.-]+)\s*==\s*([^\s;]+)", line)
        if not match:
            continue
        name = normalize_py_name(match.group(1))
        version = match.group(2)
        add_package_result(results, "requirements", path, name, version, advisory)


def scan_agent_file(path: Path, results: list[dict[str, str]], high_signal_config: bool) -> None:
    try:
        text = path.read_text(errors="ignore")
    except Exception:
        return

    if high_signal_config and path.parent.name == ".claude" and path.name in {"settings.json", "settings.local.json"}:
        try:
            data = json.loads(text)
        except Exception:
            data = {}
        hooks = data.get("hooks") if isinstance(data, dict) else None
        if hooks is not None:
            text = json.dumps(hooks, sort_keys=True)
            patterns = PERSISTENCE_PATTERNS
        else:
            # Claude permission history often contains benign curl/bash commands.
            # Without hooks, only rare known compromise markers are useful.
            patterns = MARKDOWN_PERSISTENCE_PATTERNS
            high_signal_config = False
    else:
        patterns = PERSISTENCE_PATTERNS if high_signal_config else MARKDOWN_PERSISTENCE_PATTERNS

    for pattern in patterns:
        if pattern in text:
            results.append(
                {
                    "verdict": "PERSISTENCE_INDICATOR" if high_signal_config else "TEXT_PERSISTENCE_REVIEW",
                    "source_type": "agent_config",
                    "name": pattern,
                    "version": "",
                    "path": str(path),
                }
            )


def should_skip_dir(path: Path, extra_skip: set[str]) -> bool:
    if path.name in DEFAULT_SKIP_DIRS or path.name in extra_skip:
        return True
    return False


def walk_roots(args: argparse.Namespace, advisory: dict[str, Any]) -> dict[str, Any]:
    package_results: list[dict[str, str]] = []
    persistence_results: list[dict[str, str]] = []
    stats = {
        "roots": [str(Path(r).expanduser()) for r in args.root],
        "visited_dirs": 0,
        "site_packages": 0,
        "node_modules": 0,
        "skipped_dirs": sorted(DEFAULT_SKIP_DIRS | set(args.skip_dir)),
    }

    for root_s in args.root:
        root = Path(root_s).expanduser()
        if not root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
            path = Path(dirpath)
            stats["visited_dirs"] += 1
            dirnames[:] = [d for d in dirnames if not should_skip_dir(path / d, set(args.skip_dir))]

            if path.name in ("site-packages", "dist-packages"):
                stats["site_packages"] += 1
            if path.name == "node_modules":
                stats["node_modules"] += 1
                if not args.include_installed:
                    dirnames[:] = []
                    continue

            if "METADATA" in filenames and (path.name.endswith(".dist-info") or path.name.endswith(".egg-info")):
                if args.include_installed:
                    scan_python_metadata(path / "METADATA", advisory, package_results)
                dirnames[:] = []
                continue

            for filename in filenames:
                file_path = path / filename
                if filename == "package.json":
                    scan_package_json(file_path, advisory, package_results)
                elif filename == "package-lock.json" and "node_modules" not in file_path.parts:
                    scan_package_lock(file_path, advisory, package_results)
                elif filename in ("pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb") and "node_modules" not in file_path.parts:
                    scan_text_lock(file_path, advisory, package_results)
                elif filename.startswith("requirements") and filename.endswith(".txt"):
                    scan_requirements(file_path, advisory, package_results)

                high_signal_config = (
                    (path.name == ".claude" and filename in ("settings.json", "settings.local.json"))
                    or (path.name == ".vscode" and filename == "tasks.json")
                )
                review_text = (
                    filename in AGENT_TEXT_NAMES
                    or filename.lower().endswith((".md", ".markdown"))
                )
                if (high_signal_config or review_text) and not is_self_documentation(file_path):
                    scan_agent_file(file_path, persistence_results, high_signal_config)

    return {"stats": stats, "packages": package_results, "persistence": persistence_results}


def print_report(report: dict[str, Any]) -> None:
    packages = report["packages"]
    persistence = report["persistence"]
    bad = [r for r in packages if r["verdict"] == "BAD_EXACT_VERSION"]
    manifest_bad = [r for r in packages if r["verdict"] == "MANIFEST_SPEC_REFERENCES_BAD_VERSION"]
    text_review = [r for r in packages if r["verdict"] in {"TEXT_LOCK_REVIEW_NAME_AND_VERSION", "TEXT_LOCK_CONTAINS_WATCH_NAME", "TEXT_LOCK_CONTAINS_WATCH_PREFIX"}]
    watch = [r for r in packages if r not in bad and r not in manifest_bad and r not in text_review]
    high_persistence = [r for r in persistence if r["verdict"] == "PERSISTENCE_INDICATOR"]
    text_persistence = [r for r in persistence if r["verdict"] != "PERSISTENCE_INDICATOR"]

    print("Verdict:", end=" ")
    if bad or manifest_bad or high_persistence:
        print("review findings")
    else:
        print("no exact compromised package versions or persistence indicators found")

    print("\nCoverage:")
    for key, value in report["stats"].items():
        print(f"  {key}: {value}")

    def section(title: str, rows: list[dict[str, str]]) -> None:
        print(f"\n{title}:")
        if not rows:
            print("  none")
            return
        for r in rows:
            version = f"@{r['version']}" if r.get("version") else ""
            print(f"  [{r['verdict']}] {r['name']}{version}  {r['path']}")

    section("High-risk package findings", bad + manifest_bad)
    section("Persistence indicators", high_persistence)
    section("Text-only lockfile review findings", text_review)
    section("Text-only persistence review findings", text_persistence)
    section("Name-only/watch/non-bad package findings", watch)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--advisory", required=True, help="JSON file with bad_versions/watch_names/watch_prefixes")
    parser.add_argument("--root", action="append", required=True, help="Root to scan; may be repeated")
    parser.add_argument("--include-installed", action="store_true", help="Scan node_modules and Python dist-info metadata")
    parser.add_argument("--skip-dir", action="append", default=[], help="Additional directory basename to skip")
    parser.add_argument("--json-output", help="Optional path for full JSON report")
    args = parser.parse_args()

    advisory = load_advisory(Path(args.advisory))
    report = walk_roots(args, advisory)
    print_report(report)
    if args.json_output:
        Path(args.json_output).write_text(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
