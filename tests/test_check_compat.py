# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Daniel Cook (cook0001), Matteo Iaccarino, Yan Zhaltkevich, Albert Steinhof, and T2TahoeFixup contributors. All Rights Reserved.

"""Unit tests for .github/scripts/check_compat.py."""

import importlib.util
import shutil
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / ".github" / "scripts" / "check_compat.py"

spec = importlib.util.spec_from_file_location("check_compat", SCRIPT)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)

T2_MACS = [
    ("MacBookAir8,1", "Mac-827FAC58A8FDFA22", "j140k", True),
    ("MacBookAir8,2", "Mac-226CB3C6A851A671", "j140a", True),
    ("MacBookAir9,1", "Mac-0CFF9C7C2B63DF8D", "j230k", True),
    ("MacBookPro15,1", "Mac-937A206F2EE63C01", "j680", True),
    ("MacBookPro15,2", "Mac-827FB448E656EC26", "j132", True),
    ("MacBookPro15,3", "Mac-1E7E29AD0135F9BC", "j780", True),
    ("MacBookPro15,4", "Mac-53FDB3D8DB8CA971", "j213", True),
    ("MacBookPro16,1", "Mac-E1008331FDC96864", "j152f", False),
    ("MacBookPro16,2", "Mac-5F9802EFE386AA28", "j214k", False),
    ("MacBookPro16,3", "Mac-E7203C0F68AA0004", "j223", True),
    ("MacBookPro16,4", "Mac-A61BADE1FDAD7B05", "j215", False),
    ("MacPro7,1", "Mac-27AD2F918AE68F61", "j160", False),
    ("Macmini8,1", "Mac-7BA5B2DFE22DDD8C", "j174", True),
    ("iMac20,1", "Mac-CFF7D910A743CAAF", "j185", False),
    ("iMac20,2", "Mac-AF89B6D9451A490B", "j185f", False),
    ("iMacPro1,1", "Mac-7BA5B2D9E42DDD94", "j137", True),
]


def _make_bp(root: Path) -> None:
    ds = root / "bridgepatcher" / "datasets"
    ds.mkdir(parents=True)
    (ds / "os_data.py").write_text(textwrap.dedent("""\
        import enum
        raise RuntimeError('must never execute')
        class os_data(enum.IntEnum):
            sequoia = 24
            tahoe = 25
            max_os = 99
    """))
    (ds / "model_array.py").write_text(
        "raise RuntimeError('must never execute')\n"
        "T2Macs = [" + ", ".join(repr(m) for m, *_ in T2_MACS) + "]\n"
    )
    entries = "".join(
        f"    {m!r}: {{'Board ID': {b!r}, 'SecureBootModel': {s!r}, "
        f"'Max OS Supported': os_data.os_data.{'sequoia' if d else 'max_os'}}},\n"
        for m, b, s, d in T2_MACS
    )
    (ds / "smbios_data.py").write_text(
        "raise RuntimeError('must never execute')\n"
        "smbios_dictionary = {\n" + entries + "}\n"
    )


class CheckCompatTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.bp = self.tmp / "bp"
        _make_bp(self.bp)

    def test_current_repo_passes(self):
        bp_models = checker.read_bridgepatcher_models(self.bp)
        self.assertEqual(checker.check_repo(REPO, bp_models), [])

    def test_detects_missing_board_and_overlapping_kernel_range(self):
        copy = self.tmp / "repo"
        shutil.copytree(REPO / "src", copy / "src")
        shutil.copy(REPO / "README.md", copy / "README.md")
        shutil.copy(REPO / "Info.plist", copy / "Info.plist")

        cfg = copy / "src" / "pre_config.cpp"
        cfg.write_text(cfg.read_text().replace('"Mac-7BA5B2DFE22DDD8C", // Macmini8,1\n', ""))
        rd = copy / "README.md"
        rd.write_text(rd.read_text().replace("<string>24.99.99</string>", "<string>25.99.99</string>"))

        bp_models = checker.read_bridgepatcher_models(self.bp)
        rules = {p["rule"] for p in checker.check_repo(copy, bp_models)}
        self.assertIn("dropped-board-id", rules)
        self.assertIn("kernel-range", rules)


if __name__ == "__main__":
    unittest.main()
