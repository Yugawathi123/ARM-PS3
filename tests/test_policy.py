"""Policy v2 unit tests: every precedence row and invariant, on hand-made signal bundles (no models needed).
Run: .venv/bin/python tests/test_policy.py"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.policy_v2 import decide        # noqa: E402

R = lambda i, sev: {"id": i, "severity": sev}
ML = lambda i, band, url=None: {"id": i, "band": band, **({"url": url} if url else {})}
U1, U2 = "https://www.amazon.in/x", "http://evil.top/login"

CASES = [
    # (name, bundle, verdict, row)
    ("empty bundle", {}, "SAFE_UNVERIFIED", 7),
    ("input not ok", {"input_ok": False, "signals": [R("url.feed_hit", "critical")]}, "UNSUPPORTED_INPUT", 1),
    ("feed hit beats everything", {"signals": [{"id": "url.feed_hit", "severity": "critical"}], "failed": ["url_model"]},
     "HIGH_RISK", 2),
    ("critical rule", {"signals": [R("msg.share_secret", "critical")]}, "HIGH_RISK", 3),
    ("critical rule not lowered by allowlist", {"signals": [R("msg.share_secret", "critical")],
                                                "links": [{"url": U1, "allowlisted": True}]}, "HIGH_RISK", 3),
    ("critical rule with a failed detector", {"signals": [R("msg.remote_access_app", "critical")],
                                              "failed": ["message_model"]}, "HIGH_RISK", 3),
    ("one medium", {"signals": [R("msg.urgent_threat", "medium")]}, "SUSPICIOUS", 5),
    ("two independent mediums", {"signals": [R("msg.urgent_threat", "medium"), R("msg.parcel_fee", "medium")]},
     "HIGH_RISK", 5),
    ("two mediums, same group", {"signals": [R("msg.urgent_threat", "medium"), R("msg.electricity_disconnect", "medium")]},
     "SUSPICIOUS", 5),
    ("medium + ML high", {"signals": [R("msg.urgent_threat", "medium"), ML("ml.message", "high")]}, "HIGH_RISK", 5),
    ("medium + ML flag only", {"signals": [R("msg.urgent_threat", "medium"), ML("ml.message", "flag")]}, "SUSPICIOUS", 5),
    ("ML high alone", {"signals": [ML("ml.message", "high")]}, "SUSPICIOUS", 5),
    ("two ML highs = one group, never HIGH_RISK", {"signals": [ML("ml.message", "high"), ML("ml.url", "high", U2)],
                                                  "links": [{"url": U2, "allowlisted": False}]}, "SUSPICIOUS", 5),
    ("ML flag alone", {"signals": [ML("ml.message", "flag")]}, "SUSPICIOUS", 5),
    ("ML band none", {"signals": [ML("ml.message", "none")]}, "SAFE_UNVERIFIED", 7),
    ("low signals never decide", {"signals": [R("url.shortener", "low"), R("msg.press_number", "low"),
                                              R("url.suspicious_tld", "low")]}, "SAFE_UNVERIFIED", 7),
    ("allowlist drops URL ML flag -> none", {"signals": [ML("ml.url", "flag", U1)],
                                             "links": [{"url": U1, "allowlisted": True}]}, "SAFE_UNVERIFIED", 7),
    ("allowlist drops URL ML high -> flag", {"signals": [ML("ml.url", "high", U1)],
                                             "links": [{"url": U1, "allowlisted": True}]}, "SUSPICIOUS", 5),
    ("allowlist drops message ML when all links allowlisted", {"signals": [ML("ml.message", "flag")],
                                                               "links": [{"url": U1, "allowlisted": True}]},
     "SAFE_UNVERIFIED", 7),
    ("no drop for message ML when a link is not allowlisted",
     {"signals": [ML("ml.message", "flag")], "links": [{"url": U1, "allowlisted": True}, {"url": U2, "allowlisted": False}]},
     "SUSPICIOUS", 5),
    ("no drop for message ML without links", {"signals": [ML("ml.message", "flag")], "links": []}, "SUSPICIOUS", 5),
    ("allowlist never lowers rules", {"signals": [R("msg.urgent_threat", "medium"), R("msg.parcel_fee", "medium")],
                                      "links": [{"url": U1, "allowlisted": True}]}, "HIGH_RISK", 5),
    ("detector failure, nothing found -> INCONCLUSIVE", {"failed": ["message_model"]}, "INCONCLUSIVE", 6),
    ("detector failure + low only -> INCONCLUSIVE", {"failed": ["url_model"], "signals": [R("url.shortener", "low")]},
     "INCONCLUSIVE", 6),
    ("detector failure + medium -> SUSPICIOUS (evidence from working detectors stands)",
     {"failed": ["url_model"], "signals": [R("msg.urgent_threat", "medium")]}, "SUSPICIOUS", 5),
    ("malformed signals are ignored", {"signals": [None, {}, {"id": ""}, "x", {"id": "ml.message", "band": "weird"}]},
     "SAFE_UNVERIFIED", 7),
    ("missing signals key", {"links": [{"url": U2, "allowlisted": False}]}, "SAFE_UNVERIFIED", 7),
]


def main():
    fails = []
    for name, bundle, verdict, row in CASES:
        r = decide(bundle)
        if (r["verdict"], r["rule_row"]) != (verdict, row):
            fails.append(f"{name}: got {r['verdict']} row {r['rule_row']}, want {verdict} row {row}")
    # invariant: a failure alone never yields HIGH_RISK or SAFE_UNVERIFIED
    for failed in (["rules"], ["message_model"], ["url_model", "url_checks"], ["link_extraction"]):
        v = decide({"failed": failed})["verdict"]
        if v != "INCONCLUSIVE":
            fails.append(f"failure {failed} alone -> {v}")
    # invariant: ML alone, any combination, never HIGH_RISK
    for b1 in ("none", "flag", "high"):
        for b2 in ("none", "flag", "high"):
            v = decide({"signals": [ML("ml.message", b1), ML("ml.url", b2, U2)]})["verdict"]
            if v == "HIGH_RISK":
                fails.append(f"ML only ({b1},{b2}) -> HIGH_RISK")
    n = len(CASES) + 4 + 9
    print(f"{n - len(fails)}/{n} policy checks passed")
    for f in fails:
        print("FAIL", f)
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
