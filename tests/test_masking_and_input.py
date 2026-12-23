"""Secrets never reach an output; files with equal names, other encodings, IPv6 and routes. Synthetic data only."""
import json
import tempfile
import unittest
from pathlib import Path

from nsviz import compare, report
from nsviz.anonymize import anonymize_texts
from nsviz.gui import State
from nsviz.masking import is_secret_opt, mask_line
from nsviz.parser import Config, decode_config
from nsviz.project import Project

HEAD = "#NS14.1 Build 1.1\nset ns config -IPAddress 192.0.2.{ip} -netmask 255.255.255.0\nset ns hostname adc{n}\nadd ha node 1 192.0.2.{peer}\n"
# @ is replaced by a marker that must not appear in any output
SAMPLE_CONFIG = r'''# old password was @comment
#add authentication ldapAction old -serverIP 192.0.2.9 -ldapBindDnPassword @commented
add authentication ldapAction ldap1 -serverIP 192.0.2.5 -ldapBindDnPassword @ldap -encrypted
add authentication radiusAction rad1 -serverIP 192.0.2.6 -radKey @rad
add authentication tacacsAction tac1 -serverIP 192.0.2.7 -tacacsSecret @tac
add authentication OAuthAction oa1 -clientID abc -clientSecret @oauth
add snmp community @community ALL
add snmp user su1 -group g -authType SHA -authPasswd @snmpauth -privType AES -privPasswd @snmppriv
add system user admin1 @hash -encrypted
add aaa user bob -password @aaa
add aaa kcdAccount kcd1 -realmStr EXAMPLE -kcdPassword @kcd
add gslb site s1 192.0.2.8 -sitePassword @site
add ssl certKey ck1 -cert a.pem -key a.key -passcrypt @passcrypt
add ssl wrapkey wk1 -password @wrap -salt @salt
add ipsec profile ip1 -psk @psk
add cloud credential -tenantIdentifier t -applicationID x -applicationSecret @cloud
add lb monitor mon1 LDAP -scriptName nsldap.pl -password @monitor -secondaryPassword @second
add lb monitor mon2 USER -scriptName nsmysql.pl -scriptArgs "database=db1;user=u1;password=@args"
add lb monitor mon3 HTTP -customHeaders "Authorization: Basic @basic\r\n"
add rewrite action rwa insert_http_header Authorization "\"Bearer @bearer\""
add responder action rsp redirect "\"https://user1:@url@app.example.com/\""
add rewrite policy rwp true rwa
add lb vserver v1 HTTP 192.0.2.50 80
bind lb vserver v1 -policyName rwp -priority 100 -type REQUEST
bind service svc_missing -monitorName mon2
'''


def pair(folder: Path) -> list[Path]:
    out = []
    for n, (ip, peer) in enumerate(((10, 11), (11, 10)), 1):
        f = folder / f"node{n}" / "ns.conf"
        f.parent.mkdir()
        # the user name separator in the URL is a real @, so only markers followed by a letter group are replaced
        body = SAMPLE_CONFIG.replace("@app.", "\0app.").replace("@", f"LEAK{n}x").replace("\0", "@")
        f.write_text(HEAD.format(ip=ip, peer=peer, n=n) + body, encoding="utf-8")
        out.append(f)
    return out


class Masking(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.files = pair(Path(self.tmp.name))

    def lines_with_leak(self, text):
        return sorted({x[:160] for x in text.splitlines() if "LEAK" in x})

    def test_ha_report_has_no_secret(self):
        p = Project.load([self.tmp.name])
        self.assertEqual([g.kind for g in p.groups], ["ha"])
        self.assertEqual(self.lines_with_leak(json.dumps(p.to_dict(), indent=0)), [])
        self.assertNotIn("LEAK", report.render(p))
        for f in p.findings:
            self.assertNotIn("LEAK", repr(f), f.rule_id)

    def test_ha_difference_of_a_secret_is_still_reported(self):
        p = Project.load([self.tmp.name])
        d = next(x for x in p.diffs["g1"] if "ldap1" in x["key"])
        self.assertEqual(d["kind"], "differs")
        self.assertIn("***", d["a"])
        self.assertIn("masked value differs", d["a"])

    def test_no_redact_keeps_values(self):
        p = Project.load([self.tmp.name], redact=False)
        self.assertIn("LEAK1xldap", json.dumps(p.to_dict()))

    def test_comparison_has_no_secret(self):
        res = compare.compare(Project.load([str(self.files[0])]), Project.load([str(self.files[1])]))
        self.assertNotIn("LEAK", json.dumps(res))

    def test_anonymized_config_has_no_secret(self):
        items = [(f.name, f.read_text(encoding="utf-8")) for f in self.files]
        for options in ({}, {"names": False, "text": False, "literals": False, "urls": False, "fqdns": False}):
            out, st, _ = anonymize_texts(items, options)
            self.assertEqual(self.lines_with_leak("\n".join(t for _, t in out)), [], options)
            self.assertTrue(st["structure_ok"])
            self.assertIn("-ldapBindDnPassword removed", out[0][1])  # the marker itself is not renamed

    def test_ordinary_lines_stay_exactly_as_they_are(self):
        for line in ("add ssl certKey ck1 -cert \"a b.pem\"  -key a.key", "set system parameter -strongpassword enableall -minpasswordlen 8",
                     "bind ssl vserver v1 -certkeyName ck1", 'add rewrite action a replace "HTTP.REQ.HEADER(\\"Host\\")" "\\"x\\""',
                     "set aaa parameter -enableSessionStickiness YES", "# password policy: see the operations manual",
                     'add rewrite policy p "HTTP.REQ.HEADER(\\"Authorization\\").EXISTS" a', "add tm trafficAction t -persistentCookie OFF"):
            self.assertEqual(mask_line(line), line)

    def test_unknown_option_with_a_telling_name(self):
        self.assertTrue(is_secret_opt("someNewPassword", "abc"))
        self.assertFalse(is_secret_opt("someNewPassword", "ENABLED"))
        self.assertFalse(is_secret_opt("passwordChange", "x"))


class SameFileName(unittest.TestCase):
    A = ("#NS14.1 Build 1.1\nset ns hostname adcA\nadd server used1 192.0.2.60\nadd lb monitor mon_x HTTP\n"
         "add ns variable var1 -type \"text(20)\" -init mon_x\nadd lb vserver v1 HTTP 192.0.2.50 80\n")
    B = ("#NS14.1 Build 1.1\nset ns hostname adcB\nadd server o1 192.0.2.61\nadd server o2 192.0.2.62\nadd server o3 192.0.2.63\n"
         "add lb vserver v9 HTTP 192.0.2.70 80\n")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for n, t in (("a", self.A), ("b", self.B)):
            (self.root / n).mkdir()
            (self.root / n / "ns.conf").write_text(t, encoding="utf-8")

    def test_cleanup_does_not_mix_the_files(self):
        p = Project.load([str(self.root)])
        self.assertEqual([d.cfg.name for d in p.devices], ["a/ns.conf", "b/ns.conf"])
        c = next(d["clean"] for k, d in p.dep.items() if k.endswith("|mon_x"))
        self.assertFalse(c["sure"])  # the name is used in a line that stays

    def test_roles_and_pair_by_label(self):
        files = [str(self.root / n / "ns.conf") for n in "ab"]
        p = Project.load(files, [("ns.conf", "ns_2.conf")], {"ns.conf": "primary", "ns_2.conf": "secondary"}, names=["ns.conf", "ns_2.conf"])
        self.assertEqual([(g.kind, [d.role for d in g.devices]) for g in p.groups], [("ha", ["primary", "secondary"])])

    def test_same_file_twice(self):
        f = str(self.root / "a" / "ns.conf")
        self.assertEqual(len({d.cfg.name for d in Project.load([f, f]).devices}), 2)

    def test_upload_does_not_replace_a_file_added_by_path(self):
        st = State()
        self.addCleanup(lambda: __import__("shutil").rmtree(st.dir, ignore_errors=True))
        st.paths["ns.conf"] = self.root / "a" / "ns.conf"
        self.assertEqual(st.add_upload("conf", "ns.conf", b"set ns hostname x\n"), "ns_2.conf")
        self.assertEqual(st.add_upload("conf", "ns.conf", b"set ns hostname y\n"), "ns_3.conf")
        self.assertEqual(st.paths["ns.conf"], self.root / "a" / "ns.conf")


class Input(unittest.TestCase):
    def load(self, text):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "x.conf"
            f.write_text(text, encoding="utf-8")
            return Project.load([str(f)])

    def test_encodings(self):
        text = "#NS14.1 Build 1.1\nset ns hostname adc\nadd lb vserver v1 HTTP 192.0.2.50 80\n"
        for enc in ("utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be"):
            cfg = Config.parse_text(decode_config(text.encode(enc)))
            self.assertEqual((cfg.version, cfg.hostname, len(cfg.statements)), ("14.1", "adc", 2), enc)
        self.assertEqual(decode_config(b""), "")

    def test_ipv6_backend_is_an_address(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "front.conf").write_text("set ns hostname front\nadd server s6 2001:DB8:0::5\nadd service svc6 s6 SSL 443\n"
                                                 "add lb vserver v6 SSL 2001:db8::50 443\nbind lb vserver v6 svc6\n", encoding="utf-8")
            (Path(td) / "back.conf").write_text("set ns hostname back\nadd lb vserver b6 SSL 2001:db8::5 443\n", encoding="utf-8")
            p = Project.load([td])
        self.assertEqual(p.to_dict()["linking"]["sources"], [])
        self.assertEqual([x["confidence"] for x in p.links], ["high"])

    def test_routes_with_the_same_network(self):
        p = self.load("set ns config -IPAddress 192.0.2.10 -netmask 255.255.255.0\nadd route 10.0.0.0 255.0.0.0 192.0.2.2\n"
                      "add route 10.0.0.0 255.255.0.0 192.0.2.3\nadd route 10.0.0.0 255.255.0.0 198.51.100.1\nrm route 10.0.0.0 255.0.0.0 192.0.2.2\n")
        r = [n for n in p.groups[0].graph.nodes.values() if n.kind == "route"]
        self.assertEqual([(n.label, n.props["Gateway"], len(n.lines)) for n in r], [("10.0.0.0", "192.0.2.3", 1), ("10.0.0.0", "198.51.100.1", 1)])
        f = next(x for x in p.findings if x.rule_id == "NET-001")
        self.assertIn(f.node, p.groups[0].graph.nodes)
        self.assertTrue(f.node.endswith("198.51.100.1"))

    def tls(self, extra=""):
        p = self.load("add lb vserver v1 SSL 192.0.2.50 443\n" + extra)
        return [(f.severity, f.msgs["en"][:17]) for f in p.findings if f.rule_id == "TLS-002"]

    def test_tls_default(self):
        self.assertEqual(self.tls(), [("medium", "TLS 1.0 + TLS 1.1")])
        self.assertEqual(self.tls("set ssl vserver v1 -tls1 DISABLED -tls11 DISABLED\n"), [])
        self.assertEqual(self.tls("set ssl vserver v1 -tls1 DISABLED\n"), [("medium", "TLS 1.1 not set f")])
        self.assertEqual(self.tls("set ssl vserver v1 -tls1 ENABLED -tls11 DISABLED\n")[0][0], "high")
        self.assertEqual(self.tls("add ssl profile p1 -tls1 DISABLED -tls11 DISABLED\nset ssl vserver v1 -sslProfile p1\n"), [])
        self.assertEqual(self.tls("set ssl vserver v1 -sslProfile not_in_this_file\n"), [])


if __name__ == "__main__":
    unittest.main()


class HeaderValues(unittest.TestCase):
    def test_no_line_breaks_in_header_values(self):
        from nsviz.gui import _header_value
        self.assertEqual(_header_value('attachment; filename="a b.conf"'), 'attachment; filename="a b.conf"')
        self.assertEqual(_header_value("x\r\nSet-Cookie: a=b"), "xSet-Cookie: a=b")
        for bad in ("x\x00y", "x\x7fy"):
            with self.assertRaises(ValueError):
                _header_value(bad)


class PageHardening(unittest.TestCase):
    def test_pages_encode_server_values_and_check_the_return_address(self):
        root = Path(__file__).resolve().parent.parent / "nsviz" / "assets"
        gui = (root / "gui.html").read_text(encoding="utf-8")
        self.assertIn("encodeURIComponent(r.id)", gui)
        self.assertIn("encodeURIComponent(lang)", gui)
        self.assertIn("encodeURIComponent(TOKEN)", gui)
        restore = (root / "restore.html").read_text(encoding="utf-8")
        self.assertIn("encodeURIComponent(new URLSearchParams(R.edit", restore)
