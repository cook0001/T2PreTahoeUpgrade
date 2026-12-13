#!/usr/bin/env python3
"""check_compat.py: verify T2PreTahoeUpgrade model tables and disjoint kernel range.

Parses BridgePatcher datasets statically via ast (no external code execution) and
reads T2TahoeFixup/T2PreTahoeUpgrade source as text to enforce:
  dropped-board-id      every Tahoe-dropped T2 Mac is in kPreDroppedBoardIds
  dropped-bridge-model  every Tahoe-dropped T2 Mac is in kPreDroppedBridgeModels
  misplaced-model       no Tahoe-supported T2 Mac is in kPreDropped*
  kernel-range          plugin_entry.cpp stays strictly Darwin 23..24 (Sonoma..Sequoia)
                        and README OpenCore MinKernel/MaxKernel (23.0.0..24.99.99)
                        stays strictly disjoint from T2TahoeFixup (25.0.0+)
  scope-isolation       src/ does not reference AppleImage4, _namei, ACM, or WLAN hooks
"""

from __future__ import annotations

import argparse
import ast
import json
import plistlib
import re
import sys
from pathlib import Path

STRING_RE = re.compile(r'"((?:[^"\\\n]|\\.)*)"')
PACKAGES = ("bridgepatcher", "opencore_legacy_patcher")
FORBIDDEN_HOOK_REFS = (
    "AppleImage4",
    "image4_trust",
    "_namei",
    "AppleCredentialManager",
    "AppleBCMWLANCore",
)


class SourceError(Exception):
    pass


def _strip_comments(text: str) -> str:
    out, i, n = [], 0, len(text)
    while i < n:
        if text[i] == '"':
            end = i + 1
            while end < n and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            out.append(text[i : end + 1])
            i = end + 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _array_body(text: str, name: str, file: str) -> str:
    match = re.search(rf"\b{name}\s*\[[^\]]*\]\s*=\s*\{{(.*?)\}}\s*;", text, re.DOTALL)
    if not match:
        raise SourceError(f"couldn't find {name}[] in {file}")
    return match.group(1)


def _parse_python(path: Path) -> ast.Module:
    try:
        return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError, UnicodeDecodeError) as error:
        raise SourceError(f"parsing {path.name} failed: {type(error).__name__}: {error}") from error


def _extract_int(node: ast.AST):
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, ast.USub)
        and isinstance(node.operand, ast.Constant)
        and type(node.operand.value) is int
    ):
        return -node.operand.value
    return None


def read_bridgepatcher_models(bp_root: Path) -> dict[str, dict]:
    pkg = None
    for name in PACKAGES:
        if (bp_root / name / "datasets" / "smbios_data.py").is_file():
            pkg = bp_root / name
            break
    if pkg is None:
        raise SourceError(f"{bp_root} is not a BridgePatcher checkout")

    os_tree = _parse_python(pkg / "datasets" / "os_data.py")
    os_vals: dict[str, int] = {}
    for node in os_tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "os_data":
            for stmt in node.body:
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    iv = _extract_int(stmt.value)
                    if iv is not None:
                        os_vals[stmt.targets[0].id] = iv
                elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                    iv = _extract_int(stmt.value)
                    if iv is not None:
                        os_vals[stmt.target.id] = iv
    if "tahoe" not in os_vals:
        raise SourceError("os_data.tahoe missing from BridgePatcher")
    tahoe = os_vals["tahoe"]

    ma_tree = _parse_python(pkg / "datasets" / "model_array.py")
    t2_macs: list[str] = []
    for node in ma_tree.body:
        val = None
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "T2Macs" for t in node.targets):
            val = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "T2Macs":
            val = node.value
        if isinstance(val, (ast.List, ast.Tuple)):
            t2_macs = [e.value for e in val.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            break
    if not t2_macs:
        raise SourceError("T2Macs missing from BridgePatcher model_array.py")

    sm_tree = _parse_python(pkg / "datasets" / "smbios_data.py")
    sm_dict = None
    for node in sm_tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "smbios_dictionary" for t in node.targets
        ):
            sm_dict = node.value
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "smbios_dictionary"
        ):
            sm_dict = node.value
    if not isinstance(sm_dict, ast.Dict):
        raise SourceError("smbios_dictionary missing from BridgePatcher smbios_data.py")

    smbios: dict[str, dict] = {}
    for k, v in zip(sm_dict.keys, sm_dict.values):
        if not (isinstance(k, ast.Constant) and isinstance(k.value, str) and isinstance(v, ast.Dict)):
            continue
        entry: dict = {}
        for fk, fv in zip(v.keys, v.values):
            if not (isinstance(fk, ast.Constant) and isinstance(fk.value, str)):
                continue
            if fk.value in ("Board ID", "SecureBootModel") and isinstance(fv, ast.Constant) and isinstance(fv.value, str):
                entry[fk.value] = fv.value
            elif fk.value == "Max OS Supported":
                iv = _extract_int(fv)
                if iv is not None:
                    entry[fk.value] = iv
                elif isinstance(fv, ast.Attribute):
                    attr = fv.value.attr if fv.attr == "value" and isinstance(fv.value, ast.Attribute) else fv.attr
                    if attr in os_vals:
                        entry[fk.value] = os_vals[attr]
        smbios[k.value] = entry

    models: dict[str, dict] = {}
    for model in t2_macs:
        data = smbios.get(model) or {}
        if "Board ID" not in data or "Max OS Supported" not in data:
            continue
        sbm = data.get("SecureBootModel")
        models[model] = {
            "board": data["Board ID"],
            "bridge": f"{sbm}ap".lower() if isinstance(sbm, str) and sbm else None,
            "dropped": data["Max OS Supported"] < tahoe,
        }
    return models


def _parse_kernel_tuple(ver: str) -> tuple[int, int, int] | None:
    parts = ver.strip().split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return None
    return (int(parts[0]), int(parts[1]), int(parts[2]))


def check_repo(root: Path, bp_models: dict[str, dict], t2tf_root: Path | None = None) -> list[dict[str, str]]:
    problems: list[dict[str, str]] = []

    def report(rule: str, subject: str, message: str) -> None:
        problems.append({"rule": rule, "subject": subject, "message": message})

    src_dir = root / "src"
    cfg_text = _strip_comments((src_dir / "pre_config.cpp").read_text(encoding="utf-8"))
    entry_text = _strip_comments((src_dir / "plugin_entry.cpp").read_text(encoding="utf-8"))

    dropped_ids = set(STRING_RE.findall(_array_body(cfg_text, "kPreDroppedBoardIds", "src/pre_config.cpp")))
    dropped_bridges = set(STRING_RE.findall(_array_body(cfg_text, "kPreDroppedBridgeModels", "src/pre_config.cpp")))

    for model, data in sorted(bp_models.items()):
        where = f"{model} ({data['board']})"
        bridge = data["bridge"]
        if data["dropped"]:
            if data["board"] not in dropped_ids:
                report("dropped-board-id", where, f"missing from kPreDroppedBoardIds")
            if bridge and bridge not in dropped_bridges:
                report("dropped-bridge-model", where, f"{bridge} missing from kPreDroppedBridgeModels")
        else:
            if data["board"] in dropped_ids:
                report("misplaced-model", where, "Tahoe-supported T2 Mac listed in kPreDroppedBoardIds")
            if bridge and bridge in dropped_bridges:
                report("misplaced-model", where, f"Tahoe-supported bridge {bridge} listed in kPreDroppedBridgeModels")

    # Enforce Darwin 23..24 (Sonoma..Sequoia) runtime gate in plugin_entry.cpp
    if "KernelVersion::Sonoma" not in entry_text or "KernelVersion::Sequoia" not in entry_text:
        report("kernel-range", "src/plugin_entry.cpp", "must explicitly gate runtime to KernelVersion::Sonoma..KernelVersion::Sequoia")
    if "KernelVersion::Tahoe" in entry_text:
        report("kernel-range", "src/plugin_entry.cpp", "must not activate on KernelVersion::Tahoe (overlaps T2TahoeFixup)")

    # Enforce README OpenCore MinKernel/MaxKernel stays disjoint from 25.0.0+
    readme_path = root / "README.md"
    if readme_path.is_file():
        readme = readme_path.read_text(encoding="utf-8")
        m_min = re.search(r"<key>MinKernel</key>\s*<string>([^<]+)</string>", readme)
        m_max = re.search(r"<key>MaxKernel</key>\s*<string>([^<]+)</string>", readme)
        min_k = _parse_kernel_tuple(m_min.group(1)) if m_min else None
        max_k = _parse_kernel_tuple(m_max.group(1)) if m_max else None
        if min_k is None or max_k is None:
            report("kernel-range", "README.md", "OpenCore snippet missing valid MinKernel/MaxKernel")
        elif min_k < (23, 0, 0) or max_k >= (25, 0, 0) or min_k > max_k:
            report("kernel-range", "README.md", f"OpenCore kernel range {m_min.group(1)}..{m_max.group(1)} must stay within 23.0.0..24.99.99")

    # Cross-check T2TahoeFixup if supplied: verify T2TahoeFixup stays >= KernelVersion::Tahoe (25)
    if t2tf_root and (t2tf_root / "src" / "plugin_entry.cpp").is_file():
        t2tf_entry = _strip_comments((t2tf_root / "src" / "plugin_entry.cpp").read_text(encoding="utf-8"))
        if "getKernelVersion() < KernelVersion::Tahoe" not in t2tf_entry:
            report("kernel-range", "T2TahoeFixup", "T2TahoeFixup no longer gates getKernelVersion() < KernelVersion::Tahoe; verify disjoint kernel ranges")

    # Enforce Info.plist executable/name consistency
    plist = plistlib.loads((root / "Info.plist").read_bytes())
    if plist.get("CFBundleExecutable") != "T2PreTahoeUpgrade":
        report("plist", "Info.plist", f"unexpected CFBundleExecutable: {plist.get('CFBundleExecutable')!r}")

    # Enforce strict scope isolation (no Image4/VFS/ACM/WLAN hooks)
    for path in sorted(src_dir.glob("*")):
        if path.suffix not in (".c", ".cpp", ".h", ".hpp"):
            continue
        clean = _strip_comments(path.read_text(encoding="utf-8"))
        for sym in FORBIDDEN_HOOK_REFS:
            if f'"{sym}"' in clean:
                report("scope-isolation", f"src/{path.name}", f"references out-of-scope symbol {sym!r}")

    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--bridgepatcher", type=Path, required=True)
    ap.add_argument("--t2tahoefixup", type=Path)
    ap.add_argument("--json", type=Path)
    args = ap.parse_args()

    try:
        bp_models = read_bridgepatcher_models(args.bridgepatcher.resolve())
        problems = check_repo(args.root.resolve(), bp_models, args.t2tahoefixup.resolve() if args.t2tahoefixup else None)
    except (SourceError, OSError) as error:
        print(f"::error::{error}", file=sys.stderr)
        return 2

    if args.json:
        args.json.write_text(json.dumps({"problems": problems}, indent=2) + "\n", encoding="utf-8")

    for p in problems:
        print(f"PROBLEM [{p['rule']}] {p['subject']}: {p['message']}")
    if not problems:
        print("OK - T2PreTahoeUpgrade models and kernel range (23..24) are aligned and disjoint from T2TahoeFixup (25+)")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
