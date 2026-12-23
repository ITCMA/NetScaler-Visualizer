"""What counts as a secret in a ns.conf, and how it is masked.

One place for the report, the comparison, the rule evidence and the anonymizer. Three kinds of secrets are recognized:

* values of options that hold a secret (known names plus name endings such as ``...password`` or ``...secret``),
* positional secrets (``add system user <name> <password>``, ``add snmp community <community> ...``),
* secrets inside free text: authorization headers, credentials in URLs, ``password=...`` and commented-out commands.

The recognition is based on names and patterns and is no guarantee, see docs/PRIVACY.md.
"""
from __future__ import annotations

import re

MASK = "***"

# exact option names (lower case)
SECRET_OPTS = {
    "password", "passwd", "pwd", "passplain", "passcrypt", "passphrase", "pempassword", "keyvalue", "ldapbinddnpassword", "radkey",
    "secret", "secretkey", "sharedsecret", "sharedsecretkey", "presharedkey", "psk", "authpasswd", "privpasswd", "authpassword",
    "privpassword", "bindpassword", "clientsecret", "encryptedpassword", "encryptedsecret", "accountpassword", "tacacssecret",
    "sessionkey", "serversecret", "secondarypassword", "applicationsecret", "salt", "communityname", "community", "tokenkey",
    "apikey", "accesskey", "secretaccesskey",
}
# options that are not in the list but end like one; a plain switch value (ENABLED, NO, ...) stays visible for these
_SECRET_END = re.compile(r"(password|passwd|passphrase|passcrypt|secret|secretkey|privatekey|sharedkey|apikey|accesskey|psk)$")
NOT_SECRET = {"strongpassword", "forcepassword"}
_SWITCH = {"enabled", "disabled", "on", "off", "yes", "no", "true", "false", "none", "all", "enableall", "enablelocal"}
# object type -> index of the positional argument that is a secret
POSITIONAL_SECRETS = {"system user": 1, "aaa user": 1, "snmp community": 0}

_SCHEME = re.compile(r"(?i)\b(basic|bearer|digest|ntlm|negotiate)(\s+)([A-Za-z0-9+/=._~-]{4,})")
_URL_CRED = re.compile(r"(://[^\s/:@\"']*:)([^\s/@\"']+)(@)")
_PARAM = re.compile(r"(?i)\b(password|passwd|pwd|passphrase|client_secret|secret|api[_-]?key|access_token)(=)([^\s\"'&\\;,)]{3,})")
_API_HEADER = re.compile(r"(?i)\b(x-api-key|api-key|x-auth-token)(\s*:\s*)([^\s\"'\\]{4,})")
_PROSE = re.compile(r"(?i)\b(password|passwort|kennwort|passwd|passphrase|pwd|secret|psk|community)\b"
                    r"(\s*(?:=|:|\bis\b|\bwas\b|\bist\b|\bwar\b|\blautet\b)\s*)(\S+)")
_HINT = re.compile(r"(?i)pass|kennwort|pwd|key|secret|psk|salt|communit|user|basic|bearer|digest|ntlm|negotiate|token|://")
COMMANDS = {"add", "set", "bind", "unbind", "rm", "unset", "link", "unlink"}


def is_secret_opt(name: str, value: str = "") -> bool:
    """True if the option (without the leading '-') holds a secret."""
    low = (name or "").lower()
    if low in SECRET_OPTS:
        return True
    return low not in NOT_SECRET and bool(_SECRET_END.search(low)) and value.lower() not in _SWITCH


def mask_text(text: str, mask: str = MASK) -> str:
    """Mask credentials inside a text value (header, URL, expression)."""
    auth = "authorization" in text.lower()

    def scheme(m: re.Match) -> str:
        # "Basic authentication" is prose, "Basic dXNlcjpw..." is not
        return m.group(1) + m.group(2) + mask if auth or re.search(r"[\d=+/]", m.group(3)) else m.group(0)
    text = _SCHEME.sub(scheme, text)
    text = _URL_CRED.sub(lambda m: m.group(1) + mask + m.group(3), text)
    text = _PARAM.sub(lambda m: m.group(1) + m.group(2) + mask, text)
    return _API_HEADER.sub(lambda m: m.group(1) + m.group(2) + mask, text)


def mask_comment(line: str, mask: str = MASK) -> str:
    """Mask secrets in a comment line: commented-out commands like commands, other text by pattern."""
    head = re.match(r"\s*#+\s*", line)
    if not head:
        return line
    body = line[head.end():]
    first = body.split(None, 1)[0].lower() if body.split() else ""
    if first in COMMANDS:
        return head.group(0) + mask_line(body, mask)
    return head.group(0) + _PROSE.sub(lambda m: m.group(1) + m.group(2) + mask, mask_text(body, mask))


def mask_line(line: str, mask: str = MASK) -> str:
    """Mask secrets in a config line. A line without secrets is returned exactly as it is."""
    from .parser import is_option, parse_statement, quote
    if not _HINT.search(line):  # most lines: nothing that could be a secret
        return line
    if line.lstrip().startswith("#"):
        return mask_comment(line, mask)
    st = parse_statement(line, 0, "")
    if st is None:
        return mask_text(line, mask)
    n_type = 1 + len(st.etype.split())
    pos_secret = POSITIONAL_SECRETS.get(st.etype)
    whole = mask_text(line, mask)  # a scheme or header can be recognized by its neighbours in the line
    out, changed, opt, pos = [], False, None, 0
    auth = "authorization" in line.lower()
    for i, t in enumerate(st.tokens):
        txt = t.text
        if i >= n_type:
            if is_option(t):
                opt = t.text[1:]
            else:
                if opt is None:
                    secret = pos == pos_secret and bool(txt)
                    pos += 1
                else:
                    secret = is_secret_opt(opt, txt)
                if secret:
                    out.append(mask)
                    changed = changed or txt != mask
                    continue
                new = mask_text(txt, mask)
                if auth and new == txt:
                    new = _SCHEME.sub(lambda m: m.group(1) + m.group(2) + mask, txt)
                changed = changed or new != txt
                txt = new
        out.append(quote(txt) if t.quoted else txt)
    return " ".join(out) if changed else whole


def secret_values(cfg) -> set[str]:
    """All option and positional secrets of a parsed config (used to check an output for leftovers; never write them out)."""
    vals: set[str] = set()
    for st in cfg.statements:
        for k, v in st.opts.items():
            vals |= {x for x in v if is_secret_opt(k, x)}
        i = POSITIONAL_SECRETS.get(st.etype)
        if i is not None and len(st.args) > i:
            vals.add(st.args[i])
    return {v for v in vals if v and v != MASK}
