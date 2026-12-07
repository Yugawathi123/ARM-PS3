"""Builds shared/learn/learn.json for the Learn tab (scam types, daily tips, "Spot the scam" quiz).

Quiz questions are the hand-written golden cases (shared/golden/golden_cases.jsonl, origin "handwritten"): they are
examples written for testing, not real messages, and the app says so. Edge cases (empty input etc.) are skipped.
Explanations are per category, written here. Nothing is downloaded.

    .venv/bin/python ml/ui/make_learn_assets.py
"""
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "shared/learn/learn.json"   # copied into the app by scripts/copy_assets_to_android.sh

WHY = {
    # scams
    "kyc": "Banks never block your account through an SMS link. KYC is updated in the bank's own app or branch.",
    "account_phishing": "A threat that your account will be blocked plus a link is the classic phishing pattern.",
    "otp_share": "No bank, courier or company will ever ask you to share an OTP. The OTP is the key to your money.",
    "upi_collect": "You never need to enter your UPI PIN to RECEIVE money. A PIN is only for paying.",
    "parcel_customs": "Couriers do not ask for a small 'fee' through a random link to release a parcel.",
    "digital_arrest": "Police, CBI or courts never arrest anyone over a video call or ask you to move money to a 'safe account'.",
    "fake_job": "Real jobs do not pay you for likes or reviews and then ask you to deposit money for 'tasks'.",
    "reward_refund": "Reward points and refunds do not 'expire today' behind a link that asks for card details.",
    "electricity": "Electricity boards send notices through official channels, not 'call this number tonight' SMS.",
    "loan_app": "Instant loans with 'no documents' are a common trap for harassment and hidden charges.",
    "lottery": "You cannot win a lottery you never entered, and real prizes never ask for a fee first.",
    "remote_access": "Never install AnyDesk, TeamViewer or similar apps on request: they let a stranger control your phone.",
    "traffic_challan": "Traffic fines are paid on the official e-challan site, not through an unknown link.",
    "family_emergency": "A 'new number' asking urgently for money: call the person on their old number first.",
    "sim_block": "Telecom companies do not block your SIM over SMS unless you call a random number.",
    "phishing_url": "Look at the real web address: brand names in the wrong place or odd endings (.top, .xyz) are warning signs.",
    # benign
    "otp": "A real OTP message only gives a code and tells you NOT to share it. It asks you to do nothing else.",
    "bank_alert": "A plain transaction alert with no link and no request for details is normal.",
    "delivery": "A delivery update without a payment request or strange link is normal.",
    "upi": "A payment confirmation that asks nothing of you is normal.",
    "bill_recharge": "A bill or recharge reminder with no unknown link and no threat is normal.",
    "govt_awareness": "Awareness messages warn you; they do not ask for codes or money.",
    "personal": "An everyday personal message with no money request or link is normal.",
    "appointment_reminder": "A reminder that asks for no money or codes is normal.",
    "travel": "A booking update from a known service, with no request, is normal.",
    "message_with_official_link": "The link goes to the company's real website.",
    "official_url": "This is the organisation's real web address.",
    "promo": "An ordinary advert: annoying perhaps, but it does not try to take your codes or money.",
}

SCAM_TYPES = [
    {"id": "upi_collect", "icon": "upi", "title": "UPI collect request",
     "how": "A stranger sends a 'collect request' and says you will receive money if you enter your PIN.",
     "flags": ["You must enter a PIN to 'receive' money", "Hurry: 'offer ends in 5 minutes'", "Unknown sender name"],
     "do": "Decline the request. A PIN is only ever for paying."},
    {"id": "kyc", "icon": "kyc", "title": "KYC update",
     "how": "An SMS says your bank KYC or PAN has expired and your account will be blocked today unless you click.",
     "flags": ["Threat to block your account", "A link that is not your bank's site", "Deadline of hours"],
     "do": "Open your bank's own app. Never update KYC through a link."},
    {"id": "parcel_customs", "icon": "parcel", "title": "Parcel on hold",
     "how": "A 'courier' says your parcel is stuck and asks for a small fee or your address through a link.",
     "flags": ["A parcel you did not order", "Small fee to release it", "Odd web address"],
     "do": "Track parcels only in the courier's official app with your own tracking number."},
    {"id": "digital_arrest", "icon": "police", "title": "Digital arrest",
     "how": "Someone posing as CBI, police or customs says a case is filed against you and keeps you on a video call.",
     "flags": ["'You are under digital arrest'", "Stay on the call, tell no one", "Move money to a 'safe account'"],
     "do": "Hang up. There is no such thing as a digital arrest. Call 1930 if money was sent."},
    {"id": "fake_job", "icon": "job", "title": "Fake job / task scam",
     "how": "Easy money for liking videos or writing reviews; later you must 'deposit' to unlock bigger tasks.",
     "flags": ["Paid for likes or reviews", "Telegram or WhatsApp only", "Pay a deposit to earn more"],
     "do": "Real employers never ask you to pay. Stop and report."},
]

TIPS = [
    "Banks never ask for your OTP, PIN or CVV. Not by SMS, call or chat.",
    "You never need a UPI PIN to receive money.",
    "Read the web address from the right: in 'sbi.co.in.verify-kyc.top' the real site is verify-kyc.top.",
    "A deadline of hours ('blocked today') is a pressure trick.",
    "Lost money to a fraud? Call 1930 at once: the sooner, the better the chance of stopping it.",
    "Police and CBI never question or 'arrest' anyone over a video call.",
    "Do not install screen-sharing apps (AnyDesk, TeamViewer) when a caller asks.",
    "A message from a 'new number' asking for money: call the person's old number first.",
    "Look-alike letters fool the eye: 'paypa1' uses the digit 1, not the letter l.",
    "Short links (bit.ly and others) hide where they go. Be extra careful with them.",
]


def main():
    rows = [json.loads(l) for l in (ROOT / "shared/golden/golden_cases.jsonl").open(encoding="utf-8")]
    rows = [r for r in rows if r.get("origin") == "handwritten" and r["label"] in ("scam", "benign")
            and r["category"] in WHY and r["input"].strip()]
    scams = [r for r in rows if r["label"] == "scam"]
    benign = [r for r in rows if r["label"] == "benign"]
    rnd = random.Random(7)
    rnd.shuffle(benign)
    benign = benign[:len(scams)]                       # balanced: as many safe as scam questions
    quiz = [{"id": r["id"], "text": r["input"], "scam": r["label"] == "scam", "why": WHY[r["category"]]}
            for r in scams + benign]
    rnd.shuffle(quiz)
    out = {"version": "1.0.0", "source": "shared/golden/golden_cases.jsonl (hand-written examples)",
           "scam_types": SCAM_TYPES, "tips": TIPS, "quiz": quiz}
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}: {len(quiz)} questions ({len(scams)} scam), {len(TIPS)} tips")


if __name__ == "__main__":
    main()
