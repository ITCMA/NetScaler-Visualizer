"""Turn a changed anonymized config (or a few commands) back into the original names, addresses and secrets.

Input is the original config, the mapping table written by the anonymizer, and the file that came back from support or an
AI tool. The work is done line by line, always against the anonymized text that was passed on:

- An unchanged line is replaced by the original line exactly as it was, including its secrets.
- A changed or new line is translated value by value. Values that also occur in the anonymized version of the same object
  come from the original object; everything else comes from the mapping table.
- A secret is filled in only if the same object had it at the same place. Whatever cannot be resolved (missing secrets,
  unknown pseudonyms, addresses outside the mapping, ambiguous values) is marked, and the line is written as a comment so
  that it cannot be imported by accident.

The results contain customer data and secrets: they are only written where the user asks for it and are never part of a
report, an export or the anonymized output.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .masking import MASK, POSITIONAL_SECRETS, is_secret_opt, mask_line
from .parser import FAMILIES, ONE_WORD, Statement, Token, entity_name, is_option, parse_statement, quote

FORMAT, VERSION = "nsviz-anonymization-map", 1
REMOVED = {"removed", MASK}
VERBS = {"add", "set", "bind", "unbind", "rm", "unset", "link", "unlink", "enable", "disable", "apply", "save", "clear", "rename"}

# why a line needs a look; BLOCKING ones are written as comments
FLAGS = {
    "secret": ("secret is not known, enter it by hand", "Secret ist nicht bekannt, von Hand eintragen"),
    "pseudonym": ("replacement name is not in the mapping", "Ersatzname steht nicht in der Zuordnung"),
    "address": ("address cannot be mapped to an original network", "Adresse lässt sich keinem Originalnetz zuordnen"),
    "lost": ("value was removed by the anonymization and cannot be restored", "Wert wurde beim Anonymisieren entfernt und ist nicht herstellbar"),
    "ambiguous": ("several originals are possible", "Mehrere Originale sind möglich"),
    "recreate": ("name, address or type of an existing object changed: it must be recreated or renamed",
                 "Name, Adresse oder Typ eines vorhandenen Objekts geändert: neu anlegen oder umbenennen"),
    "binding": ("binding exists with other values: remove the old binding first", "Bindung besteht mit anderen Werten: zuerst die alte Bindung lösen"),
    "removed": ("line is missing in the returned file: decide whether to remove it", "Zeile fehlt in der gelieferten Datei: über das Entfernen entscheiden"),
    "nocommand": ("not a command, left out", "kein Befehl, ausgelassen"),
    "new_address": ("new address, network taken from the mapping", "neue Adresse, Netz aus der Zuordnung übernommen"),
    "new_secret": ("contains a secret from the returned file", "enthält ein Secret aus der gelieferten Datei"),
    "readded": ("options removed by the anonymization were added again", "beim Anonymisieren entfernte Optionen wieder ergänzt"),
}
BLOCKING = {"secret", "pseudonym", "address", "lost", "ambiguous", "recreate", "binding", "removed", "nocommand"}
WARNINGS = {
    "tie": ("The commands fit several devices equally well; the first one was used. Please check the device.",
            "Die Befehle passen gleich gut zu mehreren Geräten; das erste wurde verwendet. Bitte das Gerät prüfen."),
    "unverified": ("No mapping table was given, the mapping was calculated again. With so few unchanged lines it cannot be verified: "
                   "use the mapping table of the anonymization.",
                   "Ohne Zuordnungstabelle wurde die Zuordnung neu berechnet. Bei so wenigen unveränderten Zeilen lässt sie sich nicht "
                   "bestätigen: bitte die Zuordnungstabelle der Anonymisierung verwenden."),
}

_PSEUDO = re.compile(
    r"(?P<host>(?<![\w.@-])(?:user\d+@)?(?:[\w*-]+\.)*(?:corp\d+\.internal|company\d+\.example)(?![\w-]))|"
    r"(?P<dn>\bDC=(?:corp\d+,DC=internal|company\d+,DC=example)\b)|"
    r"(?P<ip>(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.]))|"
    r"(?P<v6>(?<![\w:])2001:db8::[0-9a-f]{1,4}(?![\w:]))|"
    r"(?P<mac>(?<![\w:-])02:00:00(?::[0-9a-f]{2}){3}(?![\w:-]))|"
    r"(?P<name>(?<![A-Za-z0-9])[A-Za-z][A-Za-z0-9]*_\d{4,}(?:\.[A-Za-z0-9]{1,6})?(?![A-Za-z0-9]))|"
    r"(?P<path>(?<=/)p\d+(?![A-Za-z0-9]))|"
    r"(?P<text>(?<![A-Za-z0-9])(?:text|dn|dom)\d+(?![A-Za-z0-9]))|"
    r"(?P<word>(?<![A-Za-z0-9])w\d+(?![A-Za-z0-9]))")
_LOST = re.compile(r"0{40,}|[?&][\w.-]+=v(?=&|$|[\s\"'])")
_LOST_SECRET = re.compile(r"(?i)\b(?:basic|bearer|digest|ntlm|negotiate)\s+removed\b|[=:]\s*removed\b")


def digest(text: str) -> str:
    """Fingerprint of a config, independent of the line ends."""
    return hashlib.sha256("\n".join(text.splitlines()).encode("utf-8")).hexdigest()


def load_key(text: str) -> dict:
    """Mapping table as written by the anonymizer."""
    try:
        key = json.loads(text)
    except ValueError as e:
        raise ValueError("mapping table: not a JSON file") from e
    if not isinstance(key, dict) or key.get("format") != FORMAT or not isinstance(key.get("files"), list):
        raise ValueError("mapping table: not usable for restoring (created with a version before 0.5.2?); leave it out to calculate the mapping again")
    if key.get("version") != VERSION:
        raise ValueError("mapping table: created by a newer version")
    return key


def make_key(items: list[tuple[str, str]], options: dict | None = None, keep_literals: bool = False) -> dict:
    """Calculate the mapping again from the originals (same files, order and options as for the anonymization)."""
    from .anonymize import anonymize_texts, mapping
    key = mapping(anonymize_texts(items, options, keep_literals)[2])
    key["regenerated"] = True
    return key


def _norm(line: str) -> tuple[str, ...]:
    s = line.strip()
    return tuple(s.split()) if s.startswith("#") else tuple(t.text for t in _tokens(s))


def _tokens(s: str) -> list[Token]:
    st = parse_statement(s, 0, "")
    return st.tokens if st else []


def _values(st: Statement) -> list[tuple[str | None, int, Token]]:
    """(option, position within the option, token) of every value; positional arguments have the option None."""
    out: list[tuple[str | None, int, Token]] = []
    opt, pos = None, 0
    for t in st.tokens[1 + len(st.etype.split()):]:
        if is_option(t):
            opt, pos = t.text[1:].lower(), 0
        else:
            out.append((opt, pos, t))
            pos += 1
    return out


def _obj(st: Statement) -> tuple[str, str]:
    return st.etype, entity_name(st.etype, st.args)


def _fmt(t: Token | str, quoted: bool = False) -> str:
    text, q = (t.text, t.quoted) if isinstance(t, Token) else (t, quoted)
    return quote(text) if q or not text or re.search(r"[\s\"]", text) else text


@dataclass
class Row:
    """A difference between the original and the returned file."""
    kind: str  # changed, added, removed, skipped
    line: int  # line in the returned file (0: only in the original)
    old: str = ""
    new: str = ""
    flags: list[str] = field(default_factory=list)
    marks: list[int] = field(default_factory=list)  # index of the tokens the flags refer to
    single: bool = False  # a "set" from a list of commands: options that are not named stay as they are
    decision: str = ""  # "", accept or reject (decided by the user in the editor view)
    edited: str = ""  # corrected line
    twin: bool = False  # the corrected line is the same as the "missing" one: nothing to do
    hints: list[tuple[str, str]] = field(default_factory=list)  # (unknown name, original that is probably meant)

    @property
    def text(self) -> str:
        return self.edited or self.new

    @property
    def open(self) -> bool:
        """Still to be decided: the line is only written as a comment."""
        return not self.decision and bool(BLOCKING & set(self.flags))

    def result(self) -> str | None:
        """Line for the complete config; None if there is none."""
        if self.decision == "reject":
            return self.old or None
        if self.kind in ("removed", "skipped"):
            return None
        return f"# CHECK ({', '.join(f for f in self.flags if f in BLOCKING)}): {self.text}" if self.open else self.text

    def commands(self) -> list[str]:
        """Commands that bring the running config from the old to the new line. For changed objects they are derived from the
        differing options (set/unset)."""
        if self.decision == "reject" or self.kind == "skipped" or self.twin:
            return []
        if self.kind == "removed":
            return ["# CHECK (removed): " + self.old]
        if self.open:
            return [self.result()]
        if self.kind != "changed" or not self.old or self.single:
            return [self.text]
        a, b = parse_statement(self.old, 0, ""), parse_statement(self.text, 0, "")
        why = "binding" if a.verb not in ("add", "set") else "recreate" if a.args != b.args or _obj(a) != _obj(b) or a.verb != b.verb else ""
        if why:
            return [f"# CHECK ({why}): old: {self.old}", f"# CHECK ({why}): new: {self.text}"]
        n = 1 + len(b.etype.split())
        head = [t.text for t in b.tokens[1:n]] + ([_fmt(b.tokens[n])] if entity_name(b.etype, b.args) else [])
        out, take, changed = [], False, []
        for t in b.tokens[n:]:
            if is_option(t):
                k = t.text[1:].lower()
                take = a.opts.get(k) != b.opts.get(k)
            if take:
                changed.append(_fmt(t))
        if changed:
            out.append(" ".join(["set", *head, *changed]))
        gone = [t.text for t in a.tokens if is_option(t) and t.text[1:].lower() not in b.opts]
        if gone:
            out.append(" ".join(["unset", *head, *gone]))
        return out

    def reasons(self) -> list[str]:
        extra = [f for f in ("binding", "recreate") if any(x.startswith(f"# CHECK ({f})") for x in self.commands())]
        return self.flags + [f for f in extra if f not in self.flags]

    def check(self) -> bool:
        return not self.decision and not self.twin and bool(BLOCKING & set(self.reasons()))

    def decide(self, action: str, text: str = "") -> None:
        """Decision from the editor view. ``text`` may contain masked values; they keep their current value."""
        if action == "undo":
            self.decision = self.edited = ""
            return
        if action == "reject":
            self.decision, self.edited = "reject", ""
            return
        if action != "accept":
            raise ValueError("action")
        if self.kind in ("removed", "skipped") and not text.strip():
            self.decision = "accept"
            return
        if "\n" in text.strip() or "\r" in text.strip():
            raise ValueError("one command only")
        st = parse_statement(text, 0, "")
        if st is None or st.verb not in VERBS or len(st.tokens) < 2:
            raise ValueError("not a command")
        cur = parse_statement(self.text, 0, "")
        known = {(k, p): t.text for k, p, t in _values(cur)} if cur else {}
        masked = {(k, p): t.text for k, p, t in _values(parse_statement(mask_line(self.text), 0, ""))} if cur else {}
        out = [t.text for t in st.tokens[:1 + len(st.etype.split())]]
        vals = iter(_values(st))
        for t in st.tokens[len(out):]:
            if is_option(t):
                out.append(t.text)
                continue
            k, p, _ = next(vals)
            v = known[k, p] if MASK in t.text and masked.get((k, p)) == t.text else t.text
            if MASK in v or v in REMOVED or _LOST_SECRET.search(v):
                raise ValueError("a secret is still missing")
            out.append(_fmt(v, t.quoted))
        self.decision, self.edited = "accept", " ".join(out)


class Unresolved(ValueError):
    """The accepted line still contains a replacement name that is not in the mapping."""


@dataclass
class Result:
    device: str
    source: str
    full: bool  # a complete config came back (otherwise only some commands)
    warnings: list[str]
    unchanged: int
    entries: list  # result in order: str (line as in the original) or Row
    pseudonym: re.Pattern | None = None  # looks like a replacement name of this mapping
    saved: bool = True  # False: there are decisions that are not part of a download yet

    @property
    def rows(self) -> list[Row]:
        return [e for e in self.entries if isinstance(e, Row)]

    def decide(self, n: int, action: str, text: str = "", force: bool = False) -> None:
        """Decision for one place. A replacement name that is still in the line has to be confirmed (``force``)."""
        row = self.rows[n]
        if action == "accept" and not force and self.pseudonym and row.kind in ("changed", "added"):
            left = [m.group(0) for m in self.pseudonym.finditer(text) if m.group(0) not in row.old]
            if left:
                raise Unresolved(left[0])
        row.decide(action, text)
        self.saved = False
        gone = {}
        for r in self.rows:
            r.twin = False
            if r.kind == "removed" and not r.decision:
                gone.setdefault(_norm(r.old), r)
        for r in self.rows:
            if r.kind == "added" and r.decision == "accept" and (m := gone.pop(_norm(r.text), None)):
                r.twin = m.twin = True

    def restored(self) -> str | None:
        """The whole config with the original values (contains secrets); None if only single commands came back."""
        if not self.full:
            return None
        lines = (e.result() if isinstance(e, Row) else e for e in self.entries)
        return "\n".join(x for x in lines if x is not None) + "\n"

    def batch(self) -> str:
        """Only the commands for the changes (contains secrets)."""
        return "\n".join([f"# Changes to {self.source or self.device}. Lines marked CHECK are not active. Test before use.",
                          *(c for r in self.rows for c in r.commands())]) + "\n"

    def counts(self) -> dict[str, int]:
        c = Counter(r.kind for r in self.rows)
        return {"unchanged": self.unchanged, **{k: c[k] for k in ("changed", "added", "removed", "skipped")},
                "check": sum(1 for r in self.rows if r.check())}

    def view(self, lang: str = "en") -> dict:
        """Everything the editor view needs. Secrets are masked like in the reports."""
        i = 1 if lang == "de" else 0
        lines, rows = [], []
        for e in self.entries:
            if isinstance(e, str):
                lines.append(mask_line(e))
                continue
            lines.append(len(rows))
            text = "" if e.kind == "removed" else e.text
            old = {(k, p, t.text) for k, p, t in _values(parse_statement(e.old, 0, ""))} if e.old and text else None
            st = parse_statement(text, 0, "") if e.kind != "skipped" else None
            n = 1 + len(st.etype.split()) if st else 0
            marks = [] if e.decision else list(e.marks)
            if st and old is not None:
                vals = iter(_values(st))
                for x, t in enumerate(st.tokens[n:], n):
                    if not is_option(t):
                        k, p, _ = next(vals)
                        if (k, p, t.text) not in old:
                            marks.append(x)
            rows.append({"kind": e.kind, "line": e.line, "old": mask_line(e.old), "new": mask_line(text), "check": e.check(),
                         "decision": e.decision or ("accept" if e.twin else ""), "edited": bool(e.edited), "hints": [] if e.decision else e.hints, "marks": sorted(set(marks)), "flags": [FLAGS[f][i] for f in e.reasons()]})
        return {"device": self.device, "source": self.source, "full": self.full, "warnings": [WARNINGS[w][i] for w in self.warnings],
                "counts": self.counts(), "saved": self.saved, "lines": lines, "rows": rows,
                "parse": {"families": sorted(FAMILIES), "one_word": sorted(ONE_WORD)}}


class Device:
    """One original file together with the anonymized text that was passed on."""

    def __init__(self, name: str, source: str, original: str, sent: str, nums: list[int]) -> None:
        self.name, self.source = name, source
        self.original = original.splitlines()
        self.sent = sent.splitlines()
        self.nums = nums
        if len(self.sent) != len(nums) or any(n >= len(self.original) for n in nums):
            raise ValueError("mapping table: damaged")
        self.sent_st = [parse_statement(x, 0, "") for x in self.sent]
        self.orig_st = [parse_statement(self.original[n], 0, "") for n in nums]
        self.lines: dict[tuple, list[int]] = {}
        self.objects: dict[tuple, list[int]] = {}
        self.table: dict[str, Counter] = {}
        self.secrets: dict[tuple, set[str]] = {}
        for i, (a, o) in enumerate(zip(self.sent_st, self.orig_st)):
            self.lines.setdefault(_norm(self.sent[i]), []).append(i)
            if a is None or o is None:
                continue
            self.objects.setdefault(_obj(a), []).append(i)
            orig = {(k, p): t for k, p, t in _values(o)}
            for k, p, t in _values(a):
                src = orig.get((k, p))
                if src is None:
                    continue
                if t.text in REMOVED and src.text != t.text:
                    self.secrets.setdefault((*_obj(a), k, p), set()).add(src.text)
                else:
                    self.table.setdefault(t.text, Counter())[src.text] += 1
        self.addresses = set(re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", sent))

    def score(self, lines: list[str]) -> float:
        want = Counter(_norm(x) for x in lines if x.strip())
        exact = sum(min(n, len(self.lines.get(k, ()))) for k, n in want.items())
        known = sum(1 for x in lines if (st := parse_statement(x, 0, "")) and st.args and _obj(st) in self.objects)
        values = {t.text for x in lines for t in _tokens(x) if re.search(r"_\d{4}|\d\.\d", t.text)}
        return exact + known / 2 + sum(1 for v in values if v in self.table) / 100


class Restorer:
    def __init__(self, key: dict, originals: list[tuple[str, str]]) -> None:
        by_digest = {}
        for n, t in originals:
            by_digest.setdefault(digest(t), (n, t))
        self.devices = [Device(f["name"], by_digest[f["sha256"]][0], by_digest[f["sha256"]][1], f["text"], f["lines"])
                        for f in key["files"] if f["sha256"] in by_digest]
        if not self.devices:
            raise ValueError("none of the originals belongs to this mapping table (was the original changed after the anonymization?)")
        self.regenerated = bool(key.get("regenerated"))
        self.urls = key.get("options", {}).get("urls", True)

        def inv(name: str) -> dict[str, str]:
            return {v: k for k, v in reversed(list(key.get(name, {}).items()))}
        self.names = {**inv("filenames"), **inv("names")}
        self.kinds = {re.sub(r"_\d+.*$", "", v) for v in self.names}
        # any spelling that resembles a replacement name: servicegroup_0072xxx, Servicegroup_0072, servicegroup_072
        self.similar = re.compile(r"(?i)[\w-]*(?:" + "|".join(sorted(map(re.escape, self.kinds), key=len, reverse=True)) + r")_\d{3,}[\w-]*") \
            if self.kinds else None
        self.hosts, self.domains, self.labels = inv("hosts"), inv("domains"), inv("labels")
        self.texts, self.words, self.paths = inv("texts"), inv("words"), inv("paths")
        self.macs, self.v6 = inv("macs"), inv("v6")
        self.subnets = key.get("subnets", {})

    # ---- single values -------------------------------------------------------------------
    def _host(self, h: str, flags: list[str]) -> str:
        if h in self.hosts:
            return self.hosts[h]
        user, at, host = h.rpartition("@")
        if at:
            return user + at + self._host(host, flags)
        labels = host.split(".")
        dom = ".".join(labels[-2:])
        if dom not in self.domains:
            if self.domains:
                flags.append("pseudonym")
            return h
        return ".".join([self.labels.get(x, x) for x in labels[:-2]] + [self.domains[dom]])

    def _ip(self, s: str, dev: Device, flags: list[str]) -> str:
        net, _, host = s.rpartition(".")
        if not self.subnets:
            return s
        if net in self.subnets:
            if s not in dev.addresses:
                flags.append("address" if host == "0" else "new_address")  # a whole network is no host of a known /24
            return f"{self.subnets[net]}.{host}"
        if s.startswith(("10.", "198.18.", "198.19.")):
            flags.append("address")
        return s

    def text(self, s: str, dev: Device, flags: list[str], literal: bool = True) -> str:
        """Replace every known pseudonym inside a text; each place is replaced once."""
        def rep(m: re.Match) -> str:
            k, x = m.lastgroup, m.group(0)
            if k == "host":
                return self._host(x, flags)
            if k == "dn":
                dom = self._host(".".join(p.split("=")[1] for p in x.split(",")), flags)
                return ",".join("DC=" + p for p in dom.split("."))
            if k == "ip":
                return self._ip(x, dev, flags)
            if k == "name":
                stem, dot, ext = x.partition(".")
                if x in self.names:
                    return self.names[x]
                if stem in self.names:
                    return self.names[stem] + dot + ext
                if re.sub(r"_\d+$", "", stem).lower() in self.kinds:
                    flags.append("pseudonym")
                return x
            if k == "word" and not literal:
                return x
            return {"v6": self.v6, "mac": self.macs, "path": self.paths, "text": self.texts, "word": self.words}[k].get(x, x)
        if self.similar and any(m.group(0) not in dev.table for m in self.similar.finditer(_PSEUDO.sub("", s))):
            flags.append("pseudonym")
        if _LOST_SECRET.search(s):
            flags.append("secret")
        if any(self.urls or m.group(0).startswith("0") for m in _LOST.finditer(s)):
            flags.append("lost")
        return _PSEUDO.sub(rep, s)

    def _value(self, st: Statement, opt: str | None, pos: int, t: Token, ctx: dict, dev: Device, flags: list[str]) -> str:
        s = t.text
        if (opt, pos, s) in ctx:
            return ctx[opt, pos, s]
        secret = POSITIONAL_SECRETS.get(st.etype) == pos if opt is None else is_secret_opt(opt, s)
        if s in REMOVED:
            known = dev.secrets.get((*_obj(st), opt, pos), set())
            if len(known) == 1:
                return next(iter(known))
            if secret or known:
                flags.append("ambiguous" if known else "secret")
            return s
        if secret:
            flags.append("new_secret")
            return s
        known = dev.table.get(s)
        if known:
            if len(known) > 1:
                flags.append("ambiguous")
            return known.most_common(1)[0][0]
        return self.text(s, dev, flags, t.quoted or '"' in s)

    def _similar(self, name: str) -> str | None:
        """Original that is probably meant by a misspelled replacement name (an assumption, only offered to the user)."""
        m = re.search(r"(?i)([a-z][a-z0-9]*_)(\d{3,})", name)
        got = {self.names[x] for x in (m[1].lower() + m[2], m[1].lower() + m[2].zfill(4), m[1].lower() + m[2][:4]) if x in self.names} if m else set()
        return got.pop() if len(got) == 1 else None

    # ---- lines ---------------------------------------------------------------------------
    @staticmethod
    def _same(a: Statement, b: Statement) -> bool:
        """True if b is an edited version of a (and not another binding of the same object)."""
        if a.verb != b.verb or _obj(a) != _obj(b):
            return False
        if a.verb in ("add", "set"):
            return True
        if a.args != b.args:
            return False
        first = next(iter(a.opts.items()), None)
        return first is None or len(a.args) > 1 or b.opts.get(first[0]) == first[1]

    def _base(self, st: Statement, dev: Device, used: set[int]) -> int | None:
        want = Counter(t.text for t in st.tokens)
        best, res = 0, None
        for i in dev.objects.get(_obj(st), ()):
            a = dev.sent_st[i]
            if self._same(a, st):
                n = 1 + sum((want & Counter(t.text for t in a.tokens)).values()) + (1000 if i not in used else 0)
                if n > best:
                    best, res = n, i
        return res

    def line(self, st: Statement, dev: Device, used: set[int], full: bool = True) -> tuple[Row, int | None]:
        flags: list[str] = []
        marks: list[int] = []
        base = self._base(st, dev, used)
        ctx: dict[tuple, str] = {}
        if base is not None:
            orig = {(k, p): t.text for k, p, t in _values(dev.orig_st[base])}
            ctx = {(k, p, t.text): orig[k, p] for k, p, t in _values(dev.sent_st[base]) if (k, p) in orig}
        n_type = 1 + len(st.etype.split())
        vals = iter(_values(st))
        out = [t.text for t in st.tokens[:n_type]]
        for t in st.tokens[n_type:]:
            if is_option(t):
                out.append(t.text)
                continue
            opt, pos, _ = next(vals)
            before = len(flags)
            out.append(_fmt(self._value(st, opt, pos, t, ctx, dev, flags), t.quoted))
            if len(flags) > before:
                marks.append(len(out) - 1)
        if base is not None and base not in used and (st.verb == "add" or full and st.verb == "set"):
            gone = set(dev.orig_st[base].opts) - set(dev.sent_st[base].opts) - set(st.opts)
            keep = False
            for t in dev.orig_st[base].tokens[n_type:]:
                if is_option(t):
                    keep = t.text[1:].lower() in gone
                if keep:
                    out.append(_fmt(t))
            if gone:
                flags.append("readded")
        row = Row("added", st.line, "", " ".join(out), list(dict.fromkeys(flags)), marks)
        if "pseudonym" in flags:
            row.hints = [(m.group(0), h) for m in self.similar.finditer(row.new) if (h := self._similar(m.group(0)))]
        return row, base

    # ---- whole file ----------------------------------------------------------------------
    def restore(self, text: str, name: str = "") -> Result:
        """Translate a returned file or a list of commands."""
        lines = text.splitlines()
        scores = [d.score(lines) for d in self.devices]
        top = max(scores)
        if top == 0:
            raise ValueError("the returned file does not fit the originals: no line and no object is known")
        same = [i for i, x in enumerate(scores) if x == top]
        named = [i for i in same if self.devices[i].name == name]
        dev = self.devices[(named or same)[0]]
        warnings = ["tie"] if len(same) > 1 and not named else []

        # 1. unchanged lines
        want = Counter(_norm(x) for x in lines if x.strip())
        queue = {k: list(v) for k, v in dev.lines.items()}
        exact: dict[int, int] = {}
        for no, raw in enumerate(lines):
            q = queue.get(_norm(raw)) if raw.strip() else None
            if q:
                exact[no] = q.pop(0)
        used = set(exact.values())
        total = sum(1 for s in dev.sent_st if s)
        unchanged = sum(1 for i in used if dev.sent_st[i])
        full = unchanged * 2 >= total
        given = sum(1 for x in lines if (st := parse_statement(x, 0, "")) and st.verb in VERBS)
        if self.regenerated and unchanged * 2 < given:
            warnings.append("unverified")

        # 2. everything else; the result keeps the order of the returned file and gets back what the anonymization dropped.
        # An int stands for a line that has not come back so far.
        out: list = []
        index = {n: i for i, n in enumerate(dev.nums)}
        done = 0

        def flush(upto: int) -> None:
            nonlocal done
            if full:
                out.extend(index[n] if n in index else dev.original[n] for n in range(done, upto))
            done = max(done, upto)
        for no, raw in enumerate(lines):
            s = raw.strip()
            if no in exact:
                n = dev.nums[exact[no]]
                flush(n)
                twins = dev.lines[_norm(raw)]
                if len({dev.original[dev.nums[x]].strip() for x in twins}) > 1 and want[_norm(raw)] != len(twins):
                    out.append(Row("changed", no + 1, "", dev.original[n].strip(), ["ambiguous"]))
                else:
                    out.append(dev.original[n])
                continue
            if not s or s.startswith("```"):
                continue
            if s.startswith("#"):
                out.append(self.text(s, dev, []))
                continue
            st = parse_statement(s, no + 1, "")
            if st is None or st.verb not in VERBS or len(st.tokens) < 2:
                out.append(Row("skipped", no + 1, "", s, ["nocommand"]))
                continue
            row, base = self.line(st, dev, used, full)
            if base is not None and base not in used:
                used.add(base)
                flush(dev.nums[base])
                old = dev.original[dev.nums[base]]
                if _norm(old) == _norm(row.new):  # only the notation differed
                    out.append(old)
                    continue
                row.kind, row.old, row.single = "changed", old.strip(), not full and st.verb == "set"
            out.append(row)
        flush(len(dev.original))
        entries: list = []
        for e in out:
            if not isinstance(e, int):
                entries.append(e)
            elif e not in used:
                old = dev.original[dev.nums[e]]
                entries.append(Row("removed", 0, old.strip(), "", ["removed"]) if dev.sent_st[e] else old)
        return Result(dev.name, dev.source, full, warnings, unchanged, entries, self.similar)


def page(res: Result, lang: str = "en", edit: str = "") -> str:
    """Editor view of the result as an offline HTML page. ``edit`` is the address for decisions (only in the local GUI)."""
    from .report import read_asset, to_json
    data = {**res.view(lang), "lang": lang, "edit": edit}
    html = read_asset("restore.html")
    for key, val in (("/*__CSS__*/", read_asset("style.css")), ("/*__SYNTAX__*/", read_asset("syntax.js")), ("/*__DATA__*/", to_json(data))):
        html = html.replace(key, val, 1)
    return html


def outputs(results: list[tuple[str, Result]], lang: str = "en") -> list[tuple[str, str]]:
    """File names and texts for a list of (name of the returned file, result)."""
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for name, res in results:
        stem, i = re.sub(r"\.[A-Za-z0-9]{1,5}$", "", name) or "config", 2
        base = stem
        while stem in seen:
            stem, i = f"{base}_{i}", i + 1
        seen.add(stem)
        full = res.restored()
        if full is not None:
            out.append((f"{stem}-restored.conf", full))
        out += [(f"{stem}-changes.conf", res.batch()), (f"{stem}-review.html", page(res, lang))]
    return out


def write_private(path: Path, text: str) -> None:
    """Write a file only the user can read (the results contain secrets)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
