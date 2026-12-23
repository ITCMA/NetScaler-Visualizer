"""A changed anonymized config is turned back into the original values. Synthetic data only."""
import contextlib
import io
import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from nsviz import cli
from nsviz.anonymize import anonymize_texts, mapping
from nsviz.gui import State
from nsviz.restore import Restorer, Unresolved, digest, load_key, make_key, page

ROOT = Path(__file__).resolve().parents[1]
CONF = r'''#NS14.1 Build 1.1
# maintained by the network team
set ns config -IPAddress 172.16.5.2 -netmask 255.255.255.0
set ns hostname adc-one

add server web01 172.16.5.10
add server web02 172.16.5.11
add service svc_web01 web01 HTTP 80 -comment "Rack 7"
add lb vserver lb_shop SSL 203.0.113.7 443 -persistenceType NONE -comment "Shop"
bind lb vserver lb_shop svc_web01 -weight 1
add authentication ldapAction ld1 -serverIP 172.16.5.20 -ldapBindDnPassword LEAK1x -ldapBase "DC=acme,DC=local"
add snmp community LEAK2x ALL
add snmp community LEAK3x GET
set ssl vserver lb_shop -tls1 ENABLED -tls11 DISABLED
add rewrite action rwa insert_http_header X-Shop "\"shop.acme.de\""
'''
OPTIONS = {"comments": True}


class Base(unittest.TestCase):
    def setUp(self):
        out, _, an = anonymize_texts([("ns.conf", CONF)], OPTIONS)
        self.sent = out[0][1]
        self.key = json.loads(json.dumps(mapping(an)))
        self.rs = Restorer(self.key, [("ns.conf", CONF)])

        self.vserver, self.service, self.server = (self.name(rf"add {x} (\S+)") for x in ("lb vserver", "service", "server"))

    def name(self, pattern):
        return re.search(pattern, self.sent)[1]


class Restore(Base):
    def test_unchanged_file_gives_the_original(self):
        r = self.rs.restore(self.sent)
        self.assertEqual((r.restored(), r.rows, r.full), (CONF, [], True))

    def test_mapping_table_has_no_secret(self):
        self.assertNotIn("LEAK", json.dumps(self.key))

    def test_changed_option(self):
        r = self.rs.restore(self.sent.replace("-persistenceType NONE", "-persistenceType SOURCEIP"))
        self.assertEqual(r.restored(), CONF.replace("NONE", "SOURCEIP"))  # the removed comment is back as well
        self.assertEqual(r.batch().splitlines()[1:], ["set lb vserver lb_shop -persistenceType SOURCEIP"])

    def test_changed_line_keeps_its_secret(self):
        r = self.rs.restore(self.sent.replace("-ldapBindDnPassword", "-authTimeout 5 -ldapBindDnPassword"))
        self.assertIn("ld1 -serverIP 172.16.5.20 -authTimeout 5 -ldapBindDnPassword LEAK1x -ldapBase", r.restored())
        self.assertEqual(r.counts()["check"], 0)

    def test_single_commands(self):
        r = self.rs.restore(f"Please run:\n```\nset ssl vserver {self.vserver} -tls1 DISABLED\nadd server web_new 10.0.0.30\n```\n")
        self.assertFalse(r.full)
        self.assertIsNone(r.restored())
        self.assertEqual(r.batch().splitlines()[1:], ["set ssl vserver lb_shop -tls1 DISABLED", "add server web_new 172.16.5.30"])
        self.assertEqual(r.counts()["skipped"], 1)

    def test_doubtful_places_are_not_active(self):
        for command, flag in (("add server x 10.77.1.1", "address"), ("add server x 10.0.0.0", "address"),
                              (f"bind lb vserver {self.vserver} server_9999", "pseudonym"),
                              ("add authentication ldapAction new -serverIP 10.0.0.20 -ldapBindDnPassword removed", "secret"),
                              ("add authentication radiusAction new -radKey removed", "secret"), ("add dns addRec a.corp9.internal 10.0.0.10", "pseudonym")):
            r = self.rs.restore(command + f"\nset lb vserver {self.vserver} -timeout 5")
            self.assertIn(flag, r.rows[0].flags, command)
            self.assertTrue(r.batch().splitlines()[1].startswith("# CHECK ("), command)

    def test_misspelled_replacement_names(self):
        for bad in (self.service + "xxx", self.service.capitalize(), self.service.replace("_0", "_")):
            r = self.rs.restore(f"bind lb vserver {self.vserver} {bad}")
            self.assertIn("pseudonym", r.rows[0].flags, bad)
            self.assertEqual(r.rows[0].hints, [(bad, "svc_web01")])
            with self.assertRaises(Unresolved):
                r.decide(0, "accept", r.rows[0].new)
            self.assertTrue(r.saved)
            r.decide(0, "accept", "bind lb vserver lb_shop svc_web01")
            self.assertFalse(r.saved)
            self.assertIn("\nbind lb vserver lb_shop svc_web01\n", r.batch())
            r.decide(0, "accept", f"bind lb vserver lb_shop {bad}", force=True)
        self.assertEqual(self.rs.restore(f"bind lb vserver {self.vserver} svc_new_1").rows[0].flags, [])

    def test_correction_that_gives_the_original_line(self):
        r = self.rs.restore(self.sent.replace(f"{self.vserver} {self.service} ", f"{self.vserver} {self.service}xxx "))
        self.assertEqual([x.kind for x in r.rows], ["added", "removed"])
        r.decide(0, "accept", "bind lb vserver lb_shop svc_web01 -weight 1")
        self.assertEqual((r.counts()["check"], len(r.batch().splitlines()), r.restored()), (0, 1, CONF))
        r.decide(0, "undo")
        self.assertEqual(r.counts()["check"], 2)

    def test_names_hosts_and_networks(self):
        dom = self.name(r"(company\d+\.example)")
        r = self.rs.restore(f"add dns addRec new.{dom} 10.0.0.12\nbind service {self.service} -monitorName tcp")
        self.assertEqual(r.batch().splitlines()[1:], ["add dns addRec new.acme.de 172.16.5.12", "bind service svc_web01 -monitorName tcp"])

    def test_missing_line_and_changed_binding(self):
        text = re.sub(r"add server \S+ 10\.0\.0\.11\n", "", self.sent).replace("-weight 1", "-weight 5")
        r = self.rs.restore(text)
        self.assertNotIn("web02", r.restored())
        self.assertIn("-weight 5", r.restored())
        self.assertEqual([x[:17] for x in r.batch().splitlines()[1:]], ["# CHECK (removed)", "# CHECK (binding)", "# CHECK (binding)"])
        next(x for x in r.rows if x.kind == "removed").decide("reject")
        self.assertIn("add server web02 172.16.5.11\n", r.restored())

    def test_changed_address_needs_a_new_object(self):
        r = self.rs.restore(self.sent.replace(" 443 ", " 8443 "))
        self.assertTrue(all(x.startswith("# CHECK (recreate)") for x in r.batch().splitlines()[1:]))

    def test_decisions(self):
        r = self.rs.restore(self.sent + "add authentication ldapAction new -serverIP 10.0.0.20 -ldapBindDnPassword removed\n")
        row = r.rows[0]
        with self.assertRaises(ValueError):
            row.decide("accept", r.view()["rows"][0]["new"])
        with self.assertRaises(ValueError):
            row.decide("accept", "add server x 192.0.2.1\nrm server y")
        row.decide("accept", "add authentication ldapAction new -serverIP 172.16.5.20 -ldapBindDnPassword typed1")
        self.assertIn("\nadd authentication ldapAction new -serverIP 172.16.5.20 -ldapBindDnPassword typed1\n", r.restored())
        self.assertNotIn("typed1", json.dumps(r.view()))
        row.decide("accept", r.view()["rows"][0]["new"].replace(" new ", " newer "))  # *** keeps the secret
        self.assertIn("ldapAction newer -serverIP 172.16.5.20 -ldapBindDnPassword typed1", r.batch())
        row.decide("reject")
        self.assertEqual(r.restored(), CONF)
        row.decide("undo")
        self.assertIn("# CHECK (secret)", r.restored())

    def test_view_masks_secrets_and_escapes(self):
        r = self.rs.restore(self.sent.replace("-ldapBindDnPassword", "-authTimeout 5 -ldapBindDnPassword") + "add server </script><b> 10.0.0.30\n")
        html = page(r)
        self.assertNotIn("LEAK", html)
        self.assertNotIn("</script><b>", html)
        self.assertNotIn("/*__", html)

    def test_wrong_input(self):
        with self.assertRaises(ValueError):
            Restorer(self.key, [("ns.conf", CONF + "add server later 192.0.2.1\n")])
        with self.assertRaises(ValueError):
            self.rs.restore("add server foo 192.0.2.99\n")
        for text in ("x", "[]", '{"names": {}}'):
            with self.assertRaises(ValueError):
                load_key(text)
        self.assertEqual(digest("a\r\nb"), digest("a\nb\n"))

    def test_mapping_calculated_again(self):
        rs = Restorer(make_key([("ns.conf", CONF)], OPTIONS), [("ns.conf", CONF)])
        self.assertEqual((rs.restore(self.sent).restored(), rs.restore(self.sent).warnings), (CONF, []))
        self.assertEqual(rs.restore("add server x 10.0.0.10\n" + f"rm server {self.server}").warnings, ["unverified"])

    def test_pair_uses_the_secrets_of_the_right_device(self):
        two = CONF.replace("LEAK", "OTHER").replace("172.16.5.2 ", "172.16.5.3 ")
        items = [("a.conf", CONF), ("b.conf", two)]
        out, _, an = anonymize_texts(items, OPTIONS)
        rs = Restorer(mapping(an), items)
        r = rs.restore(out[1][1].replace("-ldapBindDnPassword", "-authTimeout 5 -ldapBindDnPassword"))
        self.assertEqual(r.source, "b.conf")
        self.assertNotIn("LEAK", r.restored())
        self.assertIn("OTHER1x", r.restored())
        self.assertEqual(rs.restore(f"set lb vserver {self.vserver} -timeout 5").warnings, ["tie"])

    def test_demo_round_trip(self):
        items = [(f.name, f.read_text(encoding="utf-8")) for f in sorted((ROOT / "examples" / "demo").glob("*.conf"))]
        out, _, an = anonymize_texts(items)
        rs = Restorer(mapping(an), items)
        for (_, original), (name, text) in zip(items, out):
            self.assertEqual(rs.restore(text, name).restored().splitlines(), original.splitlines())


class Interfaces(Base):
    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        (self.dir / "ns.conf").write_text(CONF, encoding="utf-8")

    def run_cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as o, contextlib.redirect_stderr(io.StringIO()):
            return cli.main([str(a) for a in args]), o.getvalue()

    def test_command_line(self):
        d = self.dir
        self.assertEqual(self.run_cli("anonymize", d / "ns.conf", "-o", d / "out", "--map-file", d / "map.json", "--remove", "comments")[0], 0)
        back = d / "back.conf"
        back.write_text((d / "out" / "device-001.conf").read_text(encoding="utf-8").replace("NONE", "SOURCEIP"), encoding="utf-8")
        code, text = self.run_cli("restore", back, "--original", d / "ns.conf", "--map-file", d / "map.json", "-o", d / "res")
        self.assertEqual(code, 0)
        self.assertNotIn("LEAK", text)
        self.assertEqual((d / "res" / "back-restored.conf").read_text(encoding="utf-8"), CONF.replace("NONE", "SOURCEIP"))
        self.assertEqual(sorted(f.name for f in (d / "res").iterdir()), ["back-changes.conf", "back-restored.conf", "back-review.html"])
        code, _ = self.run_cli("restore", back, "--original", d / "ns.conf", "--remove", "comments", "-o", d / "res2")
        self.assertEqual(code, 0)
        self.assertEqual(self.run_cli("restore", back, "--original", d / "out", "--map-file", d / "map.json", "-o", d / "res3")[0], 1)

    def test_gui_state(self):
        st = State()
        self.addCleanup(lambda: shutil.rmtree(st.dir, ignore_errors=True))
        st.add_upload("conf", "ns.conf", CONF.encode())
        a = st.anonymize({"options": OPTIONS})
        self.assertFalse(st.anon[a["id"]]["offer"])
        st.add_upload("returned", "back.conf", (self.sent + "add server x 10.77.1.1\n").encode())
        r = st.restore({})
        self.assertEqual((r["counts"]["unchanged"], r["counts"]["added"], r["counts"]["check"]), (12, 1, 1))
        v = st.decide(r["id"], {"row": 0, "action": "accept", "text": "add server x 192.0.2.77"})
        self.assertEqual(v["counts"]["check"], 0)
        self.assertNotIn("LEAK", json.dumps(v))
        self.assertIn("add server x 192.0.2.77", st.restored[r["id"]][1].batch())
        with self.assertRaises(ValueError):
            st.decide(r["id"], {"row": 5, "action": "accept"})
        st.reset()
        self.assertEqual(st.restored, {})

    def test_gui_texts_in_all_languages(self):
        html = (ROOT / "nsviz" / "assets" / "gui.html").read_text(encoding="utf-8")
        texts, _ = json.JSONDecoder().raw_decode(html[html.index("const L=") + 8:])
        self.assertEqual({k for k, v in texts.items() if set(v) != set(texts["en"])}, set())


if __name__ == "__main__":
    unittest.main()
