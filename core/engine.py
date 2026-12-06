"""YUGA reference engine v2: input -> detectors -> policy -> evidence (schema v2).

    from core.engine import Engine
    ev = Engine().analyze("text", source="paste")

Every detector runs inside its own guard. If one raises, it is recorded in evidence.detectors with status
"error", its signals are absent (no evidence, not risk), and the policy decides with what the other detectors
found (row 6 gives INCONCLUSIVE if nothing else decides). `fail={"message_model"}` injects a failure for tests.

The v1 engine (core/analyze.py) is unchanged: the current app and its parity test still use it until Phase 6.
"""
import hashlib
import hmac
import json
import time
import unicodedata
import uuid
from functools import lru_cache
from pathlib import Path

from core.deobfuscate import deobfuscate
from core.normalizer import normalize, classify_input
from core.rule_engine import RuleEngine, extract_links
from core.url import lists
from core.url.bloom import Bloom
from core import entities as ent
from core import policy_v2
from core import explain_v2

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_VERSION = "2.0.0"
FEED = ROOT / "artifacts" / "android" / "feed.bloom"
TEST_HMAC_KEY = b"yuga-test-only-key"     # the app uses a per-install Android Keystore key instead
MAX_LINKS = 10


def _sha(path):
    p = Path(path)
    return hashlib.sha256(p.read_bytes()).hexdigest()[:16] if p.exists() else None


def _repair_c1(text):
    """U+0080-U+009F are C1 control codes, but in real text they are almost always Windows-1252 punctuation
    (smart quotes, dashes, ellipsis) decoded as Latin-1 somewhere upstream. Restore them instead of rejecting
    the message; codes with no Windows-1252 meaning (0x81 0x8D 0x8F 0x90 0x9D) are dropped."""
    if not any("\x80" <= c <= "\x9f" for c in text):
        return text
    out = []
    for c in text:
        if "\x80" <= c <= "\x9f":
            try:
                out.append(c.encode("latin-1").decode("cp1252"))
            except UnicodeDecodeError:
                pass
        else:
            out.append(c)
    return "".join(out)


def _bad_chars(text):
    return any(unicodedata.category(c) in ("Cc", "Cs", "Co") and c not in "\t\n\r" for c in text)


def _char_offsets(text, spec):
    """For each model input position, the index in `text` of the character it came from (digit runs are capped,
    so skipped digits have no position)."""
    out, run, cap = [], 0, spec.get("digit_run_cap", 0)
    for i, ch in enumerate(text):
        if "0" <= ch <= "9":
            run += 1
            if cap and run > cap:
                continue
        else:
            run = 0
        out.append(i)
        if len(out) == spec["max_len"]:
            break
    return out


def word_highlights(text, attribution, spec, top=3):
    """Words with the largest positive attribution: [{"text", "span": [s, e], "weight"}]."""
    offs = _char_offsets(text, spec)
    per_char = [0.0] * len(text)
    for pos, a in enumerate(attribution[:len(offs)]):
        per_char[offs[pos]] += a
    words, start = [], None
    for i, ch in enumerate(text + " "):
        if not ch.isspace() and start is None:
            start = i
        elif ch.isspace() and start is not None:
            words.append((start, i, sum(per_char[start:i])))
            start = None
    words = [w for w in words if w[2] > 0]
    words.sort(key=lambda w: -w[2])
    return [{"text": text[s:e], "span": [s, e], "weight": round(w, 4)} for s, e, w in words[:top]]


class Engine:
    def __init__(self, hmac_key=TEST_HMAC_KEY, feed_path=FEED):
        self.rules = RuleEngine()
        self.key = hmac_key
        self.feed = Bloom.load(feed_path) if Path(feed_path).exists() else None
        self.versions = self._versions(feed_path)

    @staticmethod
    def _versions(feed_path):
        pol, _ = policy_v2.load_policy()
        art = ROOT / "artifacts" / "android"
        spec = lambda n: json.load(open(art / f"{n}.json")) if (art / f"{n}.json").exists() else {}
        return {"schema": SCHEMA_VERSION, "policy": pol["version"],
                "message_rules": _sha(ROOT / "shared/rules/message_rules.yaml"),
                "url_rules": _sha(ROOT / "shared/rules/url_rules.yaml"),
                "brands": _sha(ROOT / "shared/brands/brand_list.csv"),
                "allowlist": _sha(lists.ALLOWLIST),
                "message_model": spec("message_v2").get("pte_sha256", "")[:16] or None,
                "url_model": spec("url_v2").get("pte_sha256", "")[:16] or None,
                "feed": _sha(feed_path),
                "prompt": explain_v2.PROMPT_VERSION + "/" + (_sha(explain_v2.SYSTEM) or ""),
                "action_catalog": _sha(explain_v2.CATALOG)}

    def _run(self, name, fn, fail, detectors):
        t0 = time.perf_counter()
        try:
            if name in fail:
                raise RuntimeError("injected failure (test)")
            out = fn()
            detectors.append({"id": name, "status": "ok", "latency_ms": round((time.perf_counter() - t0) * 1e3, 2)})
            return out
        except Exception as e:      # any detector problem = missing evidence + INCONCLUSIVE floor, never risk
            detectors.append({"id": name, "status": "error", "error": f"{type(e).__name__}: {e}"[:200],
                              "latency_ms": round((time.perf_counter() - t0) * 1e3, 2)})
            return None

    def analyze(self, raw, source="paste", fail=frozenset()):
        t0 = time.perf_counter()
        raw = "" if raw is None else str(raw)
        text = normalize(_repair_c1(raw))
        ev = {"schema_version": SCHEMA_VERSION, "event_id": str(uuid.uuid4()),
              "created_at_ms": int(time.time() * 1000), "source": {"type": source},
              "input_hmac_sha256": hmac.new(self.key, text.encode("utf-8"), hashlib.sha256).hexdigest(),
              "bundle_versions": self.versions}
        ok = bool(text) and len(text.encode("utf-8")) <= 4096 and not _bad_chars(text)
        if not ok:
            ev.update({"input_type": "unsupported", "entities": {}, "signals": [], "detectors": [],
                       "policy": policy_v2.decide({"input_ok": False}),
                       "explanation": {"status": "template", "text": explain_v2.template({"policy": {
                           "verdict": "UNSUPPORTED_INPUT"}})},
                       "latency_ms": {"total": round((time.perf_counter() - t0) * 1e3, 2)}})
            return ev

        detectors, signals, failed = [], [], []
        links = self._run("link_extraction", lambda: extract_links(text)[:MAX_LINKS], fail, detectors)
        if links is None:
            failed.append("link_extraction")
            links = []
        input_type = "url" if classify_input(text, [l.raw for l in links]) == "url" else "message"
        link_info = [{"url": l.raw, "canonical": l.info.canon, "etld1": l.info.etld1,
                      "allowlisted": lists.is_allowlisted(l.info), "official": l.official} for l in links]

        if input_type == "message":
            s = self._run("rules", lambda: self.rules.message_signals(text, links), fail, detectors)
            signals += s or []
            if s is None:
                failed.append("rules")
            m = self._run("message_model", lambda: self._message_ml(text), fail, detectors)
            if m is None:
                failed.append("message_model")
            elif m:
                signals.append(m)
        for l in links:
            s = self._run("url_checks", lambda l=l: self.rules.url_signals(l.info, feed=self.feed), fail, detectors)
            signals += s or []
            if s is None:
                failed.append("url_checks")
            u = self._run("url_model", lambda l=l: self._url_ml(l), fail, detectors)
            if u is None:
                failed.append("url_model")
            elif u:
                signals.append(u)

        pol = policy_v2.decide({"input_ok": True, "signals": signals, "failed": failed,
                                "links": [{"url": l["url"], "allowlisted": l["allowlisted"]} for l in link_info]})
        ev.update({"input_type": input_type,
                   "entities": {"urls": link_info, **ent.extract(text)},
                   "signals": signals, "detectors": detectors, "policy": pol,
                   "latency_ms": {"total": round((time.perf_counter() - t0) * 1e3, 2)}})
        # the template explanation is ready at once; Llama (async, Phase 5) may replace it after validation
        ev["explanation"] = {"status": "template", "text": explain_v2.template(ev)}
        return ev

    def _message_ml(self, text):
        from core.ml_detectors import message_model
        m = message_model()
        r = m.score(deobfuscate(text).clean)      # the model reads the de-disguised text; highlights use the original
        if r["band"] == "none":
            return {}
        return {"id": "ml.message", "detector": m.name, "model_version": m.version,
                "calibrated_score": round(r["score"], 4), "calibration_ece": m.ece, "band": r["band"],
                "fact": "The wording resembles known scam messages",
                "highlights": word_highlights(text, r["attribution"], m.spec), "span": None, "url": None}

    def _url_ml(self, link):
        from core.ml_detectors import url_model
        m = url_model()
        r = m.score(link.info.canon if link.info.valid else link.raw)
        if r["band"] == "none":
            return {}
        return {"id": "ml.url", "detector": m.name, "model_version": m.version,
                "calibrated_score": round(r["score"], 4), "calibration_ece": m.ece, "band": r["band"],
                "fact": f"The link {link.info.etld1 or link.raw} looks like known phishing links",
                "span": None, "url": link.raw}


@lru_cache(maxsize=1)
def default_engine():
    return Engine()
