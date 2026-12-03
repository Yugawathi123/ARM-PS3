"""Import the user's real messages from SAMPLE_MESSAGES/ into ml/data/indian_benign_seed.jsonl.

Source (provided by the user, 2026-12-03): RBI "Kehta Hai" WhatsApp awareness broadcasts in English, Hindi and
Tamil (SAMPLE_MESSAGES/ENG&HIN.docx, SAMPLE_MESSAGES/TAMIL.txt). All are legitimate (not scam). They contain no
personal data: the only numbers are RBI's public helplines.

Each message gets a `topic`. The same topic in three languages is the same message translated, so the train/test
split is made by TOPIC (build_messages.py): a topic is entirely in training or entirely held out. Otherwise the
test would contain translations of training messages and the score would be inflated.

Run: .venv/bin/python ml/data/import_sample_messages.py [--dry-run]
"""
import json
import re
import sys
import zipfile
import html
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "SAMPLE_MESSAGES"
SEED = ROOT / "ml" / "data" / "indian_benign_seed.jsonl"
TAMIL_FOOTER = "வாட்ஸ்அப் அறிவிப்பை நிறுத்த 'stop' டைப் செய்யவும்"

# topic -> words that identify it in any of the three languages (checked in this order)
TOPICS = [
    ("rekyc_camp", ["re-KYC", "री-केवाईसी", "மறு KYC"]),
    ("kyc_fraud", ["KYC Fraud", "केवाईसी संबंधी धोखाधड़ी", "KYC மோசடி"]),
    ("unclaimed_deposits", ["udgam.rbi.org.in"]),
    ("digital_arrest", ["Digital Arrest", "डिजिटल अरेस्ट", "டிஜிட்டல் கைது"]),
    ("money_mule", ["Money Mule", "अवैध धन वाहक", "money mule"]),
    ("claim_deceased", ["account holder is no more", "खाताधारक के निधन", "இறந்தபின்"]),
    ("nomination", ["Nomination", "नामांकन", "நியமனம்"]),
    ("complaints_ombudsman", ["Ombudsman", "ओम्बड्समैन", "குறைதீர்ப்பாளர"]),
    ("ckyc_number", ["CKYC"]),
    ("digital_payment", ["Digital Payment", "डिजिटल भुगतान", "டிஜிட்டல் பேமென்ட்"]),
]


def topic_of(text):
    for t, keys in TOPICS:
        if any(k.lower() in text.lower() for k in keys):
            return t
    return None


def lang_of(text):
    if re.search(r"[஀-௿]", text):
        return "ta"
    if re.search(r"[ऀ-ॿ]", text):
        return "hi"
    return "en"


def clean(block):
    lines = [l.rstrip() for l in block.replace("\r\n", "\n").split("\n")]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(l if l.strip() else "" for l in lines)


def docx_messages(path):
    x = zipfile.ZipFile(path).read("word/document.xml").decode("utf-8")
    paras = [html.unescape("".join(re.findall(r"<w:t(?: [^>]*)?>(.*?)</w:t>", p, flags=re.S)))
             for p in re.findall(r"<w:p[ >].*?</w:p>", x, flags=re.S)]
    # messages are separated by 2+ empty paragraphs; inside a message there is at most one
    out, cur, blank = [], [], 0
    for p in paras:
        if not p.strip():
            blank += 1
            if blank >= 2 and cur:
                out.append(clean("\n".join(cur)))
                cur = []
            continue
        if blank == 1 and cur:
            cur.append("")
        blank = 0
        cur.append(p)
    if cur:
        out.append(clean("\n".join(cur)))
    return out


def tamil_messages(path):
    raw = path.read_text(encoding="utf-8").replace("\r\n", "\n")
    blocks = raw.split(TAMIL_FOOTER)
    out = []
    for bi, block in enumerate(blocks):
        # some messages follow each other without a footer: split where a known first line starts
        parts = re.split(r"\n(?=(?:உங்கள் )?பழைய வங்கிக் கணக்குகளில்|உங்கள் CKYC எண்ணை தெரிந்து)", block)
        for pi, p in enumerate(parts):
            if not p.strip():
                continue
            footer = bi < len(blocks) - 1 and pi == len(parts) - 1     # this part was followed by the footer
            out.append(clean(p + ("\n" + TAMIL_FOOTER if footer else "")))
    return out


def main():
    msgs = [(m, "SAMPLE_MESSAGES/ENG&HIN.docx") for m in docx_messages(SRC / "ENG&HIN.docx")]
    msgs += [(m, "SAMPLE_MESSAGES/TAMIL.txt") for m in tamil_messages(SRC / "TAMIL.txt")]
    rows = []
    for text, f in msgs:
        t = topic_of(text)
        assert t, f"no topic for: {text[:80]!r}"
        rows.append({"text": text, "label": "not_scam", "category": "govt_info", "topic": t, "lang": lang_of(text),
                     "source": "user_real_rbi_broadcast", "file": f, "date_received": "2026", "real": True})
    for r in rows:
        print(f"{r['topic']:22s} {r['lang']} {len(r['text']):5d} chars {len(r['text'].encode()):5d} B | "
              f"{r['text'][:70]!r}")
    print(len(rows), "messages")
    if "--dry-run" in sys.argv:
        return
    keep = [l for l in open(SEED, encoding="utf-8") if l.strip() and json.loads(l).get("_template")]
    with open(SEED, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(keep)
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print("->", SEED.relative_to(ROOT), f"({len(keep)} template lines kept)")


if __name__ == "__main__":
    main()
