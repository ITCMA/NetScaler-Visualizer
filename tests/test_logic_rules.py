"""Logic rules (LOG-nnn) with synthetic configurations (documentation addresses only)."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from nsviz.project import Project  # noqa: E402


def findings(src: str):
    with tempfile.TemporaryDirectory() as td:
        f = Path(td) / "ns.conf"
        f.write_text(src)
        return Project.load([str(f)]).findings


BAD = """\
add vpn intranetApplication app1 ANY 198.51.100.0 -netmask 255.255.255.0
add vpn vserver gw SSL 192.0.2.50 443 -authentication OFF
add authentication ldapAction la -serverIP 192.0.2.10
add authentication ldapPolicy lp ns_true la
add vpn sessionAction sa -icaProxy ON
add vpn sessionPolicy sp true sa
bind vpn global -intranetIP 198.51.100.10 255.255.254.0
bind vpn global -intranetApplication app1
bind vpn global -policyName sp -priority 10
bind vpn vserver gw -intranetIP 198.51.100.0 255.255.254.0
bind vpn vserver gw -intranetApplication app1
bind vpn vserver gw -policy sp -priority 10
bind vpn vserver gw -policy lp -priority 100
bind vpn vserver gw -policy lp -priority 110
add server s1 192.0.2.20
add service svc1 s1 HTTP 80 -healthMonitor NO
bind service svc1 -monitorName http
add lb vserver lb1 SSL 192.0.2.60 80
add lb vserver lb2 HTTP 192.0.2.61 443
"""

GOOD = """\
add vpn intranetApplication app1 ANY 198.51.100.0 -netmask 255.255.255.0
add vpn vserver gw SSL 192.0.2.50 443
bind vpn global -intranetIP 203.0.113.0 255.255.255.0
bind vpn vserver gw -intranetIP 198.51.100.0 255.255.255.0
bind vpn vserver gw -intranetApplication app1
add server s1 192.0.2.20
add service svc1 s1 HTTP 80
bind service svc1 -monitorName http
"""


TLS_BAD = """\
add ssl profile p_fe -sslProfileType FE -tls13 DISABLED
bind ssl profile p_fe -eccCurveName X25519_MLKEM768
add ssl profile p_old -sslProfileType FE
add ssl profile p_unused -sslProfileType FE
add lb vserver v1 SSL 192.0.2.60 443 -sslProfile p_old
add lb vserver v2 SSL 192.0.2.61 443
add lb vserver v3 SSL 192.0.2.62 443
set ssl vserver v3 -sslProfile p_fe
add ssl certkey c1 -cert c1.pem -key c1.key
bind ssl vserver v1 -certkeyName c1
"""

TLS_GOOD = """\
add ssl profile p_fe -sslProfileType FE
bind ssl profile p_fe -eccCurveName X25519_MLKEM768
add lb vserver v1 SSL 192.0.2.60 443 -sslProfile p_fe
add ssl certkey c1 -cert c1.pem -key c1.key
add ssl certkey ca1 -cert ca1.pem
link ssl certkey c1 ca1
bind ssl vserver v1 -certkeyName c1
"""


class TlsExtraTests(unittest.TestCase):
    def test_bad(self):
        got = [f.rule_id for f in findings(TLS_BAD)]
        for rid in ("TLS-013", "TLS-014", "TLS-015", "TLS-016"):
            self.assertIn(rid, got, rid)
        self.assertEqual(got.count("TLS-013"), 2)  # profile p_old and v2 without profile (p_fe has the curve)

    def test_good(self):
        got = [f.rule_id for f in findings(TLS_GOOD)]
        for rid in ("TLS-013", "TLS-014", "TLS-015", "TLS-016"):
            self.assertNotIn(rid, got, rid)


NIST_BAD = """\
add lb vserver v1 SSL 192.0.2.60 443
bind ssl vserver v1 -cipherName TLS1.2-AES256-GCM-SHA384
bind ssl vserver v1 -cipherName TLS1.2-ECDHE-RSA-AES256-SHA384
bind ssl vserver v1 -cipherName TLS1.3-AES256-GCM-SHA384
"""

NIST_GOOD = """\
add lb vserver v1 SSL 192.0.2.60 443
set ssl vserver v1 -ocspStapling ENABLED
bind ssl vserver v1 -cipherName TLS1.2-ECDHE-RSA-AES256-GCM-SHA384
bind ssl vserver v1 -cipherName TLS1.3-AES256-GCM-SHA384
"""


class NistTests(unittest.TestCase):
    def test_bad(self):
        got = {f.rule_id: f for f in findings(NIST_BAD)}
        for rid in ("TLS-017", "TLS-018", "TLS-019"):
            self.assertIn(rid, got, rid)
        self.assertIn("AES256-GCM-SHA384", got["TLS-017"].message)
        self.assertNotIn("TLS1.3", got["TLS-017"].message)

    def test_good(self):
        got = [f.rule_id for f in findings(NIST_GOOD)]
        for rid in ("TLS-017", "TLS-018", "TLS-019"):
            self.assertNotIn(rid, got, rid)


class LogicRuleTests(unittest.TestCase):
    def test_bad_config_triggers_all(self):
        got = {}
        for f in findings(BAD):
            got.setdefault(f.rule_id, []).append(f)
        for rid in ("LOG-001", "LOG-002", "LOG-003", "LOG-005", "LOG-006", "LOG-007"):
            self.assertIn(rid, got, rid)
        self.assertEqual(len(got["LOG-001"]), 2)   # intranet IP overlap and intranet application
        self.assertEqual(len(got["LOG-006"]), 2)
        self.assertEqual(len(got["LOG-001"][0].evidence), 2)  # both binding lines as evidence
        lines = BAD.splitlines()
        for rid in ("LOG-001", "LOG-002", "LOG-003", "LOG-005", "LOG-006", "LOG-007"):
            for f in got[rid]:
                self.assertTrue(f.span and f.span in lines[f.line - 1], (rid, f.span))  # underline text is on the finding's line
        self.assertEqual(got["LOG-002"][0].span, "sp")

    def test_good_config_is_quiet(self):
        self.assertEqual([f.rule_id for f in findings(GOOD) if f.rule_id.startswith("LOG-")], [])


if __name__ == "__main__":
    unittest.main()


class VendorTests(unittest.TestCase):
    BAD = "\n".join(["add vpn vserver gw SSL 192.0.2.50 443", "set vpn parameter -splitDns BOTH",
                     "set ssl vserver gw -cipherRedirect ENABLED", "add cluster instance 1",
                     "set ns rpcNode 192.0.2.1 -srcIP 192.0.2.1", "set lb parameter -HttpOnlyCookieFlag DISABLED"]) + "\n"
    GOOD = "\n".join(["add vpn vserver gw SSL 192.0.2.50 443", "set vpn parameter -splitDns REMOTE",
                      "set aaa parameter -loginEncryption ENABLED", "add cluster instance 1 -secureHeartbeats ENABLED",
                      "set ns rpcNode 192.0.2.1 -secure YES"]) + "\n"
    RIDS = ("AAA-009", "VPN-004", "TLS-020", "CLU-003", "NET-004", "LB-004")

    def test_bad(self):
        got = {f.rule_id for f in findings(self.BAD)}
        for rid in self.RIDS:
            self.assertIn(rid, got, rid)

    def test_good(self):
        got = {f.rule_id for f in findings(self.GOOD)}
        for rid in self.RIDS:
            self.assertNotIn(rid, got, rid)


class Prio2Tests(unittest.TestCase):
    def test_clientauth_and_cycle(self):
        bad = "\n".join(["add lb vserver v1 SSL 192.0.2.60 443", "set ssl vserver v1 -clientAuth ENABLED",
                         "add authentication policylabel a -loginSchema x", "add authentication policylabel b -loginSchema x",
                         "bind authentication policylabel a -policyName p -priority 100 -nextFactor b",
                         "bind authentication policylabel b -policyName p -priority 100 -nextFactor a"]) + "\n"
        got = [f.rule_id for f in findings(bad)]
        self.assertIn("LOG-008", got)
        self.assertEqual(got.count("LOG-009"), 1)
        good = "\n".join(["add lb vserver v1 SSL 192.0.2.60 443", "set ssl vserver v1 -clientAuth ENABLED",
                          "bind ssl vserver v1 -certkeyName ca1 -CA", "add authentication policylabel a -loginSchema x",
                          "add authentication policylabel b -loginSchema x",
                          "bind authentication policylabel a -policyName p -priority 100 -nextFactor b"]) + "\n"
        got = [f.rule_id for f in findings(good)]
        self.assertNotIn("LOG-008", got)
        self.assertNotIn("LOG-009", got)
