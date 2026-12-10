import http.client
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from nsviz import gui, tray  # noqa: E402


class FakeBar:
    """Stands in for the Cocoa menu bar item: run() is the 'user' who opens the window twice and quits."""
    instances: list = []

    def __init__(self, version, port, on_open, on_quit, lang="en"):
        self.version, self.port, self.on_open, self.on_quit, self.lang = version, port, on_open, on_quit, lang
        self.log = []
        FakeBar.instances.append(self)

    def run(self):
        self.on_open()
        self.log.append("opened")
        self.on_quit()

    def stop(self):
        self.log.append("stop")


class TrayTextsTest(unittest.TestCase):
    def test_languages(self):
        self.assertIn("beenden", tray.texts("de-DE")["quit"])
        self.assertIn("beenden", tray.texts("de_AT")["quit"])
        self.assertEqual(tray.texts("fr-FR"), tray.TEXTS["en"])
        self.assertEqual(tray.texts(""), tray.TEXTS["en"])

    def test_all_texts_complete_and_formattable(self):
        for lang, t in tray.TEXTS.items():
            self.assertEqual(set(t), set(tray.TEXTS["en"]), lang)
            t["status"].format(version="1", port=2)
            t["tooltip"].format(version="1", port=2)

    def test_not_available_off_macos(self):
        with mock.patch.object(tray.sys, "platform", "linux"):
            self.assertFalse(tray.available())


class InstanceFileTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.file = Path(self.tmp.name) / "sub" / "instance.json"

    def test_write_is_private_and_remove_checks_token(self):
        gui._write_instance(self.file, 1234, "tok")
        if sys.platform != "win32":  # POSIX permission bits do not exist on Windows
            self.assertEqual(self.file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(self.file.read_text())["port"], 1234)
        gui._remove_instance(self.file, "other")
        self.assertTrue(self.file.exists())
        gui._remove_instance(self.file, "tok")
        self.assertFalse(self.file.exists())

    def test_stale_file_is_ignored_and_removed(self):
        gui._write_instance(self.file, 1, "tok")  # nothing listens on port 1
        self.assertIsNone(gui._find_running(self.file))
        self.assertFalse(self.file.exists())

    def test_missing_or_broken_file(self):
        self.assertIsNone(gui._find_running(self.file))
        self.file.parent.mkdir(parents=True)
        self.file.write_text("{not json")
        self.assertIsNone(gui._find_running(self.file))


class ServeWithTrayTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.file = Path(self.tmp.name) / "instance.json"
        FakeBar.instances.clear()

    def _patches(self):
        return (mock.patch.object(gui.tray, "available", return_value=True),
                mock.patch.object(gui.tray, "MenuBar", FakeBar),
                mock.patch.object(gui.tray, "system_language", return_value="de-DE"))

    def test_start_open_quit_cleans_up(self):
        opened = []
        p1, p2, p3 = self._patches()
        with p1, p2, p3, mock.patch.object(gui.webbrowser, "open", side_effect=opened.append):
            rc = gui.serve(open_browser=False, instance_file=self.file)
        self.assertEqual(rc, 0)
        bar = FakeBar.instances[0]
        self.assertEqual(bar.lang, "de-DE")
        self.assertEqual(bar.log, ["opened"])
        self.assertEqual(len(opened), 1)
        self.assertRegex(opened[0], r"^http://127\.0\.0\.1:\d+/\?t=")
        self.assertFalse(self.file.exists())  # instance file removed on quit

    def test_second_start_only_opens_running_instance(self):
        """While the first instance is running, a second start opens its URL and starts no server."""
        results = {}
        p1, p2, p3 = self._patches()

        class Bar(FakeBar):
            def run(inner):  # noqa: N805
                # the first instance is up: start a second one
                with mock.patch.object(gui.webbrowser, "open", side_effect=lambda u: results.setdefault("second", u)):
                    results["rc"] = gui.serve(open_browser=True, instance_file=self.file)
                results["instances"] = len(FakeBar.instances)
                info = json.loads(self.file.read_text())
                results["port"] = info["port"]
                inner.on_quit()

        with p1, p2, p3, mock.patch.object(gui.tray, "MenuBar", Bar), mock.patch.object(gui.webbrowser, "open"):
            gui.serve(open_browser=False, instance_file=self.file)
        self.assertEqual(results["rc"], 0)
        self.assertEqual(results["instances"], 1)  # no second menu bar item
        m = re.match(r"^http://127\.0\.0\.1:(\d+)/\?t=", results["second"])
        self.assertEqual(int(m.group(1)), results["port"])

    def test_page_shutdown_stops_the_menu_bar_item(self):
        p1, p2, p3 = self._patches()
        done = {}

        class Bar(FakeBar):
            def run(inner):  # noqa: N805
                info = json.loads(self.file.read_text())
                c = http.client.HTTPConnection("127.0.0.1", info["port"], timeout=5)
                c.request("POST", "/api/shutdown", headers={"X-Token": info["token"]})
                done["status"] = c.getresponse().status
                import time
                for _ in range(50):
                    if "stop" in inner.log:
                        break
                    time.sleep(0.1)
                done["log"] = list(inner.log)
                inner.on_quit()

        with p1, p2, p3, mock.patch.object(gui.tray, "MenuBar", Bar), mock.patch.object(gui.webbrowser, "open"):
            gui.serve(open_browser=False, instance_file=self.file)
        self.assertEqual(done["status"], 200)
        self.assertIn("stop", done["log"])

    def test_without_tray_unchanged(self):
        """--no-tray: no instance file, the server ends with KeyboardInterrupt like before."""
        with mock.patch.object(gui.ThreadingHTTPServer, "serve_forever", side_effect=KeyboardInterrupt), \
                mock.patch.object(gui.tray, "available", return_value=True):
            self.assertEqual(gui.serve(open_browser=False, use_tray=False, instance_file=self.file), 0)
        self.assertFalse(self.file.exists())


if __name__ == "__main__":
    unittest.main()
