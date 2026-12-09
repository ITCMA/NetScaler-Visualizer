"""Config tab: full source text per config in the report data, tab and script wired in."""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nsviz import report  # noqa: E402
from nsviz.project import Project  # noqa: E402

DEMO = ROOT / "examples" / "demo"


class ConfigViewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proj = Project.load([str(DEMO)])
        cls.data = cls.proj.to_dict()

    def test_every_config_has_all_lines(self):
        cfgs = self.data["configs"]
        self.assertEqual(len(cfgs), sum(len(g.devices) for g in self.proj.groups))
        for c, d in zip(cfgs, [d for g in self.proj.groups for d in g.devices]):
            self.assertEqual(len(c["lines"]), len(d.cfg.lines))
            self.assertEqual(len(c["anon"]), len(c["lines"]))

    def test_findings_point_into_the_config(self):
        files = {c["file"]: len(c["lines"]) for c in self.data["configs"]}
        for f in self.data["findings"]:
            if f["line"]:
                self.assertIn(f["file"], files)
                self.assertLessEqual(f["line"], files[f["file"]], f["rule"])

    def test_secrets_masked_like_object_lines(self):
        proj = Project.load([str(DEMO)], redact=True)
        for c in proj.to_dict()["configs"]:
            for line in c["lines"]:
                self.assertNotRegex(line, r"-(?:password|encrypted\s+\S{20,})\s+(?!\*)\S{12,}", line)

    def test_report_contains_tab_and_script(self):
        html = report.render(self.proj)
        self.assertIn('id="tab-config"', html)
        self.assertIn("function renderConfig", html)
        self.assertNotIn("/*__CONFIGVIEW__*/", html)

    def test_i18n_keys_used_exist(self):
        js = (ROOT / "nsviz" / "assets" / "configview.js").read_text(encoding="utf-8")
        en = report.load_i18n()["en"]
        used = {k for k in re.findall(r"\bt\('([a-z_]+)'", js) if not k.endswith('_')} | {"cv_st_" + s for s in ("err", "warn", "note", "dead")}
        self.assertEqual({k for k in used if k not in en}, set())


if __name__ == "__main__":
    unittest.main()
