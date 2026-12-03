"""Reference cases for the URL normaliser, skeleton and feed hashing. The Kotlin port (Phase 6) must pass the
same cases. Run: .venv/bin/python tests/test_url_normalize.py"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.url.normalize import parse, skeleton, defang, osa_distance     # noqa: E402
from core.url.bloom import Bloom, _hashes                                 # noqa: E402

CASES = [
    # raw, field, expected
    ("hxxps://amaz0n-security[.]com/login", "canon", "amaz0n-security.com/login"),
    ("hxxp://evil(.)top", "host", "evil.top"),
    ("https://WWW.Example.COM/Path/", "canon", "example.com/Path"),
    ("https://www.google.com/url?q=https%3A%2F%2Fevil.top%2Flogin&sa=D", "canon", "evil.top/login"),
    ("https://l.facebook.com/l.php?u=https%3A%2F%2Fwww.google.com%2Furl%3Fq%3Dhttps%3A%2F%2Fx.top%2F", "host", "x.top"),
    ("https://www.google.com/search?q=weather", "canon", "google.com/search?q=weather"),
    ("http://xn--pple-43d.com/id", "host", "аpple.com"),
    ("https://аpple.com/", "host_ascii", "xn--pple-43d.com"),
    ("https://аpple.com/", "mixed_script", True),           # Cyrillic а + Latin pple in one label
    ("https://pаypal.com/", "mixed_script", True),
    ("https://a.b.netlify.app/x", "etld1", "b.netlify.app"),
    ("https://netbanking.hdfcbank.com/x", "etld1", "hdfcbank.com"),
    ("https://www.onlinesbi.sbi/", "etld1", "onlinesbi.sbi"),
    ("https://x.y.sbi.co.in/", "label", "sbi"),
    ("http://192.168.4.5/verify", "is_ip", True),
    ("http://3232235777/", "is_ip", True),
    ("http://paypal.com@evil.top/login", "host", "evil.top"),
    ("http://paypal.com@evil.top/login", "userinfo", "paypal.com"),
    ("http://shop.top:8080/a", "port", 8080),
    ("http://shop.top:99999/a", "bad_port", True),
]


def main():
    fails = []
    for raw, field, want in CASES:
        got = getattr(parse(raw), field)
        if got != want:
            fails.append(f"{raw!r}.{field}: got {got!r}, want {want!r}")
    for a, b in [("paypa1", "paypal"), ("amaz0n", "amazon"), ("аpple", "apple"), ("rnicrosoft", "microsoft"),
                 ("PAYPAL", "paypal")]:
        if skeleton(a) != skeleton(b):
            fails.append(f"skeleton({a!r}) != skeleton({b!r})")
    if skeleton("google") == skeleton("goggle"):
        fails.append("skeleton too loose")
    if defang("hxxps://a[.]b[.]com") != "https://a.b.com":
        fails.append("defang")
    for a, b, d in [("paypal", "paypall", 1), ("paypal", "pyapal", 1), ("flipkart", "flipkrat", 1), ("sbi", "hdfc", 4)]:
        if osa_distance(a, b) != min(d, 4):
            fails.append(f"osa({a},{b}) = {osa_distance(a, b)}")
    # hashing test vector (Kotlin must produce the same two numbers)
    h1, h2 = _hashes("h:evil.top")
    if (h1, h2) != (0xC63B0D854F686888, 0x1F039BA209EF04A5):
        fails.append(f"bloom hashes of 'h:evil.top' changed: {h1:#x} {h2:#x}")
    b = Bloom.for_capacity(100, 1e-6)
    b.add("h:evil.top")
    if "h:evil.top" not in b or "h:good.com" in b:
        fails.append("bloom add/contains")
    n = len(CASES) + 12
    print(f"{n - len(fails)}/{n} URL normaliser checks passed")
    for f in fails:
        print("FAIL", f)
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
