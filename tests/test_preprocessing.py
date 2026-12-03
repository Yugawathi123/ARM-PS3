"""Train/serve skew guard: the data pipeline must normalise text exactly like the engine does."""
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.normalizer import normalize as serve_normalize       # noqa: E402
from ml.preprocessing.text import normalize, dedup_key         # noqa: E402

CASES = ["Hi, are we meeting at 5?", "  tabs\tand\nnewlines  ", "ＵＲＧＥＮＴ ｖｅｒｉｆｙ", "susp​ended",
         "nbsp  here", "आपका खाता", "Ⅻ ﬁ ㎏", "", "　ideo　", "emoji 😀🎉"]
rnd = random.Random(1)
alphabet = list("abcXYZ 0129.,!\t\n ​　ａｂ😀आ")
CASES += ["".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 40))) for _ in range(500)]

bad = [c for c in CASES if normalize(c) != serve_normalize(c)]
assert not bad, f"{len(bad)} mismatches, e.g. {bad[:3]!r}"
assert dedup_key("Your OTP is 123456") == dedup_key("your otp is 998877!")
assert dedup_key("Visit http://a.top/x now") == dedup_key("visit www.b.xyz now")
print(f"PASS preprocessing parity on {len(CASES)} strings")
