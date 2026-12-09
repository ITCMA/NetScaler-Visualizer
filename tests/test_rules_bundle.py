import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from nsviz import rules  # noqa: E402


class RuleModulesTest(unittest.TestCase):
    def test_builtin_list_matches_folder(self):
        """A new rule module must be added to BUILTIN_MODULES (static import, needed by the packaged app)."""
        on_disk = {p.stem for p in (ROOT / "nsviz" / "rules").glob("*.py") if p.stem not in ("__init__", "context")}
        self.assertEqual(on_disk, set(rules.BUILTIN_MODULES))

    def test_all_categories_have_rules(self):
        rules.load_builtin_rules()
        cats = {r.category for r in rules.RULES.values() if r.func}
        self.assertEqual(cats, set(rules.CATEGORIES))

    def test_modules_statically_imported(self):
        src = (ROOT / "nsviz" / "rules" / "__init__.py").read_text(encoding="utf-8")
        for m in rules.BUILTIN_MODULES:
            self.assertIn(m, src.split("def load_builtin_rules")[1].split("for m in")[0])


if __name__ == "__main__":
    unittest.main()


class OverviewRulesCheckedTest(unittest.TestCase):
    def test_meta_has_rules_checked(self):
        import json, subprocess, tempfile
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "r.json"
            subprocess.run([sys.executable, "-m", "nsviz", "analyze", str(ROOT / "examples" / "demo"),
                            "-o", str(Path(d) / "r.html"), "--json", str(out)], cwd=ROOT, check=False, capture_output=True)  # exit code 2 = findings of high severity exist (not an error here)
            self.assertGreater(json.loads(out.read_text(encoding="utf-8"))["meta"]["rules_checked"], 50)
