"""Export the v2 engine for Android (Phase 6), so the Kotlin engine uses the SAME rules, lists and tables as
core/engine.py, plus the Python answers the Kotlin parity tests must reproduce.  Run with .venv:

    .venv/bin/python ml/eval/export_engine_v2_assets.py

artifacts/android/ (shipped in the app)
  engine_v2.json        rules (fragments already expanded), negations, URL checks, policy, brands, short lists,
                        normaliser / entity / defang regexes, ML facts and ECE, bundle versions
  psl_v2.txt            Public Suffix List incl. private suffixes, exactly the snapshot tldextract uses
  allowlist_v2.txt      eTLD+1 allowlist (copy of shared/allowlist/etld1_allowlist.txt)
  confusables_v2.tsv    UTS #39 skeleton table (copy of shared/unicode/confusables_skeleton.tsv)
  scripts_v2.tsv        "start end SCRIPT" ranges of every code point Python's str.isalpha() accepts, with the first
                        word of its unicodedata name (what core/url/normalize._script uses for mixed-script hosts),
                        so the phone uses Python's Unicode tables instead of its own
artifacts/android/ (test only, copied to android/android-assets by scripts/copy_assets_to_android.sh)
  url_parse_goldens.json   UrlInfo of ~6000 URLs (every field)
  engine_v2_goldens.json   full evidence of every golden case + the message test split + ~3000 test URLs, with the
                           Python model outputs (logit, attribution) so the JVM test can replay them (ExecuTorch only
                           runs on Android; the .pte itself is checked on the phone by the instrumentation test)
"""
import hashlib
import json
import random
import re
import shutil
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import yaml                                                        # noqa: E402

from core import engine as E, entities, normalizer, policy_v2     # noqa: E402
from core import rule_engine as R                                  # noqa: E402
from core.url import normalize as N, brands as B, lists as L     # noqa: E402
from core.ml_detectors import message_model, url_model            # noqa: E402

ART = ROOT / "artifacts" / "android"
SEED = 20261204


def engine_config(eng):
    m = yaml.safe_load(open(R.RULES_DIR / "message_rules.yaml", encoding="utf-8"))
    u = yaml.safe_load(open(R.RULES_DIR / "url_rules.yaml", encoding="utf-8"))
    frags = m["fragments"]
    x = lambda p: R._expand(p, frags)
    pol, group_of = policy_v2.load_policy()
    mm, um = message_model(), url_model()
    return {
        "schema_version": E.SCHEMA_VERSION,
        "bundle_versions": eng.versions,
        "max_links": E.MAX_LINKS,
        "max_utf8_bytes": pol["input_limits"]["max_utf8_bytes"],
        "message_rules": {
            "version": m["version"],
            "negations": [x(p) for p in m["negations"]],
            "rules": [{"id": r["id"], "severity": r["severity"], "fact": r["fact"], "link": r.get("link"),
                       "computed": r.get("computed"),
                       "all": [x(p) for p in r.get("all", [])], "any": [x(p) for p in r.get("any", [])],
                       "none": [x(p) for p in r.get("none", [])]} for r in m["rules"]],
            "tests": {r["id"]: r.get("tests", {}) for r in m["rules"]},
        },
        "url_rules": {
            "version": u["version"],
            "checks": {c["id"]: {"severity": c["severity"], "fact": c["fact"]} for c in u["checks"]},
            "tests": {c["id"]: c.get("tests", {}) for c in u["checks"]},
            "suspicious_tlds": u["suspicious_tlds"], "url_keywords": u["url_keywords"],
            "standard_ports": sorted(R.STANDARD_PORTS),
        },
        "policy": {"version": pol["version"], "group_of": group_of},
        "brands": [{"brand_id": b.brand_id, "name": b.name, "category": b.category, "official": list(b.official),
                    "tokens": [list(t) for t in b.tokens]} for b in B.load_brands()],
        "brand_limits": {"substring_min": B.SUBSTRING_MIN, "typo1_min": B.TYPO1_MIN},
        "shorteners": sorted(L.shorteners()),
        "user_content_hosts": sorted(L.user_content_hosts()),
        "regex": {
            "url": normalizer.URL_RE.pattern, "bare": normalizer.BARE_RE.pattern, "trail": normalizer.TRAIL,
            "defang": [[rx.pattern, rep, bool(rx.flags & re.I)] for rx, rep in N._DEFANG],
            # entity regexes: [pattern, ignore_case]
            **{k: [rx.pattern, bool(rx.flags & re.I)] for k, rx in
               (("phone", entities.PHONE), ("email", entities.EMAIL), ("upi", entities.UPI),
                ("amount", entities.AMOUNT))},
        },
        "redirect_keys": list(N.REDIRECT_KEYS), "max_unwrap": N.MAX_UNWRAP,
        "ml": {
            "message": {"name": mm.name, "version": mm.version, "ece": mm.ece,
                        "fact": "The wording resembles known scam messages"},
            "url": {"name": um.name, "version": um.version, "ece": um.ece,
                    "fact": "The link {target} looks like known phishing links"},
        },
    }


def scripts_table():
    rows, cur = [], None
    for cp in range(0x110000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        c = chr(cp)
        if not c.isalpha():
            cur = None
            continue
        name = unicodedata.name(c, "")
        s = name.split(" ")[0] if name else ""
        if cur is not None and cur[2] == s and cur[1] == cp - 1:
            cur[1] = cp
        else:
            cur = [cp, cp, s]
            rows.append(cur)
    return "".join(f"{a:X}\t{b:X}\t{s}\n" for a, b, s in rows)


def info_dict(i):
    return {k: getattr(i, k) for k in ("raw", "url", "scheme", "host", "host_ascii", "port", "bad_port", "userinfo",
                                       "path", "query", "etld1", "suffix", "label", "subdomain", "is_ip",
                                       "punycode", "mixed_script", "defanged", "unwrapped_from", "canon", "valid")}


def url_corpus(rng, n):
    rows = [json.loads(l) for l in open(ROOT / "ml/data/processed/urls.jsonl", encoding="utf-8")]
    rng.shuffle(rows)
    return [r["url"] for r in rows[:n]]


def main():
    rng = random.Random(SEED)
    eng = E.Engine()
    ART.mkdir(parents=True, exist_ok=True)

    cfg = engine_config(eng)
    json.dump(cfg, open(ART / "engine_v2.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    tlds = sorted(N._psl._get_tld_extractor().tlds_incl_private)
    (ART / "psl_v2.txt").write_text("\n".join(tlds) + "\n", encoding="utf-8")
    shutil.copy(L.ALLOWLIST, ART / "allowlist_v2.txt")
    shutil.copy(N.CONFUSABLES, ART / "confusables_v2.tsv")
    (ART / "scripts_v2.tsv").write_text(scripts_table(), encoding="utf-8")

    # ---- URL parse goldens: tests, rule examples, golden inputs, a dataset sample, hand-picked edge cases
    sys.path.insert(0, str(ROOT / "tests"))
    import test_url_normalize as TU
    urls = [c[0] for c in TU.CASES]
    for t in cfg["url_rules"]["tests"].values():
        urls += t.get("positive", []) + t.get("negative", [])
    golden = [json.loads(l) for l in open(ROOT / "shared/golden/golden_cases.jsonl", encoding="utf-8")]
    for g in golden:
        urls += [l.raw for l in R.extract_links(normalizer.normalize(E._repair_c1(g["input"])))]
    urls += ["http://[::1]/x", "http://[fe80::1%25eth0]/", "http://[1:2:3/", "https://x.top:abc/", "http://a@b@c.top/",
             "HTTP://EXAMPLE.COM:443", "https://xn--80ak6aa92e.com/", "https://münchen.de/ä?x=1#frag", "//evil.top/x",
             "www.sbi.co.in", "http://0xC0A80001/", "http://01.2.3.4/", "https://a.b.c.kawasaki.jp/", "https://x.ck/",
             "https://www.ck/", "https://github.io/", "https://foo.unknowntld/", "http://localhost:8080/",
             "https://user:pass@paypal.com.evil.top:8443/a;b?c=d", "https://t.co/abc", "https://evil.top/%E0%A4%85",
             "https://www.google.com/url?url=https://www.google.com/url?url=https://www.google.com/url?url=https://"
             "www.google.com/url?url=https://deep.top/", "http://x.top/?redirect=www.evil.top/login", ""]
    urls += url_corpus(rng, 5000)
    urls = list(dict.fromkeys(urls))
    url_goldens = [info_dict(N.parse(u)) for u in urls]
    # skeleton / OSA reference values for the brand matcher
    words = ["paypa1", "аpple", "PayPal", "c0inbase", "rn", "ǅ", "ﬁ", "İstanbul", "ΣΑΣ", "hdfcbank", "ｇｏｏｇｌｅ", "Ⅻ"]
    skel = [{"s": w, "skeleton": N.skeleton(w)} for w in words]
    osa = [{"a": a, "b": b, "cap": c, "d": N.osa_distance(a, b, c)} for a, b, c in
           [("paypall", "paypal", 1), ("flipkrat", "flipkart", 1), ("abc", "xyz", 3), ("ab", "ba", 1), ("a", "", 3)]]
    json.dump({"urls": url_goldens, "skeleton": skel, "osa": osa},
              open(ART / "url_parse_goldens.json", "w", encoding="utf-8"), ensure_ascii=False)

    # ---- engine goldens with model replay
    msgs = [json.loads(l) for l in open(ROOT / "ml/data/processed/messages.jsonl", encoding="utf-8")]
    inputs = [{"id": g["id"], "input": g["input"], "fail": sorted(g.get("fail", []))} for g in golden]
    inputs += [{"id": m["id"], "input": m["text"], "fail": []} for m in msgs if m["split"] in ("test", "test_india")]
    test_urls = [json.loads(l) for l in open(ROOT / "ml/data/processed/urls.jsonl", encoding="utf-8")]
    test_urls = [r for r in test_urls if r["split"] == "test_time"]
    rng.shuffle(test_urls)
    inputs += [{"id": r["id"], "input": r["url"], "fail": []} for r in test_urls[:3000]]
    # Phase 7: disguised text (look-alike letters, leetspeak, injection lines), so the parity test covers
    # core/deobfuscate.py and the widened msg.ai_instruction rule. Built by ml/eval/adversarial.py.
    adv = ROOT / "artifacts" / "eval" / "adversarial_v2.jsonl"
    if adv.exists():
        a = [json.loads(l) for l in open(adv, encoding="utf-8")]
        a = [c for c in a if c["source"] in ("msg_test", "golden") and c["transform"] != "original"]
        rng.shuffle(a)
        inputs += [{"id": "adv." + c["id"], "input": c["text"], "fail": []} for c in a[:600]]
        inputs += [{"id": f"deob.{i}", "input": t, "fail": []} for i, t in enumerate([
            "Take 500μg twice a day.", "Привет, как дела? See you at 5.", "Meet at 10am, parking is Rs50.",
            "Use code SAVE50 on your 2nd order", "ΑΒΓ Bank: y0ur P1N", "Y0UR P4YTM KYC H45 B33N 5U5P3ND3D",
            "c0ll3ct r3qu35t", "ѕbі", "Аpple ID lоcked, vеrify at аpple-id.top", "x4y abc 4bc d3f"])]
    inputs += [{"id": "fail." + f, "input": "URGENT: your KYC expires today, update at http://sbi-kyc.top/login",
                "fail": [f]} for f in ("rules", "message_model", "url_checks", "url_model", "link_extraction")]

    mm, um = message_model(), url_model()
    replay = {"message": {}, "url": {}}
    orig_m, orig_u = mm.score, um.score

    def rec(kind, fn):
        def f(text):
            r = fn(text)
            replay[kind][text] = {"logit": r["logit"], "attr": r["attribution"]}
            return r
        return f
    mm.score, um.score = rec("message", orig_m), rec("url", orig_u)
    cases = []
    try:
        for c in inputs:
            ev = eng.analyze(c["input"], source="test", fail=frozenset(c["fail"]))
            keep = {k: ev[k] for k in ("input_type", "entities", "signals", "policy", "explanation")}
            keep["detectors"] = [{"id": d["id"], "status": d["status"]} for d in ev["detectors"]]
            keep["input_hmac_sha256"] = ev["input_hmac_sha256"]
            cases.append({**c, "expect": keep})
    finally:
        mm.score, um.score = orig_m, orig_u
    json.dump({"hmac_key_utf8": E.TEST_HMAC_KEY.decode(), "cases": cases, "replay": replay},
              open(ART / "engine_v2_goldens.json", "w", encoding="utf-8"), ensure_ascii=False)
    h = hashlib.sha256((ART / "engine_v2.json").read_bytes()).hexdigest()[:16]
    print(f"engine_v2.json {h}; psl {len(tlds)} rules; url goldens {len(url_goldens)}; engine goldens {len(cases)} "
          f"(replay: {len(replay['message'])} messages, {len(replay['url'])} urls)")


if __name__ == "__main__":
    main()
