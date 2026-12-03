"""Synthetic Indian BENIGN transactional messages (brief Phase 2: synthetic augmentation is allowed if labelled
synthetic and kept out of every test set).

Why: the golden suite (Phase 4) showed the message model flagging 40/191 everyday Indian messages - OTPs, bank
alerts, UPI receipts, and every message with an official link - while the real test set (2011 UK/Singapore SMS)
has 0 OTPs and 1 bank alert, so it could not see this. In the training data, Indian transactional wording
appears almost only in SCAM examples of the synthetic sets. These templates add the benign side.

Rules for this file:
  - every row: origin "synthetic", source "aug_indian_benign" -> train/val only (build_messages.py enforces it)
  - templates are written independently of shared/golden/golden_cases.jsonl, and any generated message whose
    character 5-gram Jaccard similarity with a golden case is >= 0.5 is dropped, so the golden suite is not
    testing copies of its own training data
  - this is NOT a substitute for real messages: the user's real benign seed is the real test

Run: .venv/bin/python ml/data/augment_indian_benign.py   -> ml/data/seed/indian_benign_augmented.jsonl
"""
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "ml" / "data" / "seed" / "indian_benign_augmented.jsonl"
GOLDEN = ROOT / "shared" / "golden" / "golden_cases.jsonl"
N_PER_TEMPLATE = 14
SEED = 2026

BANKS = ["SBI", "HDFC Bank", "ICICI Bank", "Axis Bank", "Kotak Bank", "PNB", "Bank of Baroda", "Canara Bank",
         "Union Bank of India", "IndusInd Bank", "Yes Bank", "IDFC FIRST Bank", "Federal Bank", "Indian Bank",
         "Bank of India", "Central Bank of India", "IOB", "UCO Bank"]
APPS = ["Amazon", "Flipkart", "Swiggy", "Zomato", "Myntra", "Meesho", "Ajio", "Nykaa", "BigBasket", "Blinkit",
        "Zepto", "Uber", "Ola", "Rapido", "MakeMyTrip", "Paytm", "PhonePe", "Google Pay", "CRED", "Dream11",
        "BookMyShow", "Netflix", "Hotstar", "Spotify", "LinkedIn", "Instagram", "Facebook", "Tata Neu", "JioMart"]
MERCHANTS = ["RELIANCE FRESH", "DMART", "MORE SUPERMARKET", "SARAVANA STORES", "BHARAT PETROLEUM", "INDIAN OIL",
             "APOLLO PHARMACY", "MEDPLUS", "CAFE COFFEE DAY", "STARBUCKS", "KFC", "DOMINOS", "SWIGGY", "ZOMATO",
             "AMAZON", "FLIPKART", "IRCTC", "BESCOM", "TANGEDCO", "AIRTEL", "JIO", "VI", "ACT FIBERNET"]
NAMES = ["RAVI KUMAR", "PRIYA S", "ANAND R", "DIVYA M", "KARTHIK V", "MEENA", "ARJUN", "FATIMA", "JOSEPH",
         "LAKSHMI", "SURESH", "NEHA", "ROHIT", "SNEHA", "IMRAN", "GOPAL"]
CITIES = ["Chennai", "Bengaluru", "Hyderabad", "Mumbai", "Pune", "Delhi", "Kolkata", "Coimbatore", "Madurai",
          "Kochi", "Jaipur", "Lucknow", "Trichy", "Mysuru"]
OFFICIAL = {"SBI": "https://www.onlinesbi.sbi", "HDFC Bank": "https://www.hdfcbank.com", "ICICI Bank": "https://www.icicibank.com",
            "Axis Bank": "https://www.axisbank.com", "Amazon": "https://www.amazon.in", "Flipkart": "https://www.flipkart.com",
            "Swiggy": "https://www.swiggy.com", "Myntra": "https://www.myntra.com", "IRCTC": "https://www.irctc.co.in",
            "Airtel": "https://www.airtel.in", "Jio": "https://www.jio.com", "Income Tax": "https://www.incometax.gov.in",
            "UIDAI": "https://uidai.gov.in", "Paytm": "https://paytm.com", "PhonePe": "https://www.phonepe.com",
            "Zomato": "https://www.zomato.com", "Netflix": "https://www.netflix.com", "EPFO": "https://www.epfindia.gov.in",
            "Parivahan": "https://parivahan.gov.in", "DigiLocker": "https://www.digilocker.gov.in"}
PATHS = ["/account", "/orders", "/help", "/support/contact-us", "/offers", "/my-account/transactions", "/track",
         "/services/status", "/en/home", "/statement", "/profile/settings", "/notifications", "/faq"]


def r(rng, a, b):
    return rng.randint(a, b)


def amt(rng):
    v = rng.choice([r(rng, 10, 999), r(rng, 1000, 9999), r(rng, 10000, 99999)])
    return rng.choice([f"Rs {v:,}", f"Rs.{v:,}.00", f"INR {v:,}.{r(rng, 0, 99):02d}", f"₹{v:,}", f"Rs {v}"])


def acct(rng):
    return rng.choice(["XX", "XXXX", "**", "A/c XX", "XXXXXXXX"]) + str(r(rng, 1000, 9999))


def date(rng):
    d, m = r(rng, 1, 28), r(rng, 1, 12)
    return rng.choice([f"{d:02d}-{m:02d}-26", f"{d:02d}/{m:02d}/2026", f"{d:02d}{['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'][m-1]}26",
                       f"{d} {['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'][m-1]}"])


def otp(rng):
    return str(r(rng, 1000, 999999)).zfill(rng.choice([4, 6]))


def ref(rng):
    return str(r(rng, 10**9, 10**12 - 1))


def link(rng, brand=None):
    b = brand or rng.choice(list(OFFICIAL))
    return OFFICIAL.get(b, OFFICIAL["Amazon"]) + rng.choice(PATHS)


T = {
    # round 2 (after the golden suite still showed 9 benign false alarms): categories, not copies -
    # Indian-language OTPs, prefixed/hyphenated codes, account security notices, card lifecycle, awareness
    # messages that name scam tools. Near-copies of golden cases are still dropped below.
    "otp_lang": [
        lambda g: f"आपका {g.choice(APPS)} सत्यापन कोड {otp(g)} है। यह कोड किसी को न बताएं।",
        lambda g: f"{otp(g)} आपका ओटीपी है, {g.choice([5, 10])} मिनट के लिए मान्य। -{g.choice(BANKS)}",
        lambda g: f"உங்கள் {g.choice(APPS)} OTP {otp(g)}. இதை யாருடனும் பகிர வேண்டாம்.",
        lambda g: f"మీ OTP {otp(g)}. దీన్ని ఎవరితోనూ పంచుకోవద్దు. -{g.choice(BANKS)}",
        lambda g: f"ನಿಮ್ಮ OTP {otp(g)}. ಇದನ್ನು ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
        lambda g: f"{otp(g)} tumcha OTP aahe. Konalahi sangu naka. -{g.choice(BANKS)}",
        lambda g: f"{g.choice(APPS)} OTP: {otp(g)}. Yeh code kisi ke saath share mat kijiye.",
    ],
    "otp_formats": [
        lambda g: f"{g.choice(['G','FB','T','M','A'])}-{otp(g)} is your {g.choice(['Google','Facebook','Twitter','Microsoft','Apple'])} verification code.",
        lambda g: f"Your {g.choice(['WhatsApp','Signal','Telegram','Snapchat'])} code: {r(g,100,999)}-{r(g,100,999)}. {g.choice(['Do not share it.', 'Never share this code.', 'You can also tap this link to verify your phone.'])}",
        lambda g: f"{g.choice(APPS)}: your security code is {r(g,100,999)} {r(g,100,999)}. It expires in 10 minutes.",
        lambda g: f"Your {g.choice(['Aadhaar','PAN','DigiLocker','EPFO','UMANG'])} OTP is {otp(g)}. {g.choice(['UIDAI','The department','Officials'])} will never call you for this OTP.",
        lambda g: f"OTP {otp(g)} to update your mobile number with {g.choice(['UIDAI','EPFO','your bank'])}. Ignore if not requested.",
    ],
    "security_notice": [
        lambda g: f"New login to your {g.choice(BANKS)} {g.choice(['NetBanking','mobile app'])} on {date(g)} at {r(g,1,12)}:{r(g,10,59)}. If this wasn't you, call {g.choice(['1800 425 3800','1860 500 1111','1800 103 4455'])}.",
        lambda g: f"Your {g.choice(APPS)} account was accessed from a new device in {g.choice(CITIES)}. Not you? Change your password in the app.",
        lambda g: f"Your {g.choice(BANKS)} {g.choice(['debit','credit'])} card ending {r(g,1000,9999)} is now active. Set your PIN at any of our ATMs or in the app.",
        lambda g: f"Your new {g.choice(BANKS)} card ending {r(g,1000,9999)} has been dispatched by {g.choice(['Speed Post','BlueDart'])}. Ref {ref(g)}.",
        lambda g: f"International usage on your card ending {r(g,1000,9999)} has been {g.choice(['enabled','disabled'])} as per your request. -{g.choice(BANKS)}",
        lambda g: f"Your {g.choice(BANKS)} UPI PIN was changed successfully on {date(g)}. If you did not do this, contact the bank.",
        lambda g: f"Your mobile number linked to account {acct(g)} has been updated. If not requested, visit your branch. -{g.choice(BANKS)}",
        lambda g: f"Your {g.choice(APPS)} password was reset successfully. If you didn't do this, secure your account in the app.",
    ],
    "awareness_tools": [
        lambda g: f"{g.choice(['Never','Do not'])} install {g.choice(['AnyDesk','TeamViewer','QuickSupport','RustDesk','screen sharing apps'])} when an unknown caller asks you to. -{g.choice(BANKS)}",
        lambda g: f"Report cyber fraud at https://cybercrime.gov.in or call 1930. {g.choice(['Act within the golden hour.', 'Keep your transaction details ready.', ''])}".strip(),
        lambda g: f"Received a suspicious call or SMS? Report it on Sanchar Saathi (Chakshu). -{g.choice(['DoT','TRAI','Airtel','Jio'])}",
        lambda g: f"{g.choice(BANKS)} cautions customers: we never send links asking you to update KYC. Report suspicious messages to {g.choice(['1930','report.phishing@yourbank.example'])}.",
        lambda g: f"Fraud alert: no {g.choice(['courier company','bank','police officer','customs officer'])} will ask you to pay a fee to release a parcel. Hang up and report on 1930.",
        lambda g: f"Remember: you never need to enter your UPI PIN to receive money. -{g.choice(['NPCI','PhonePe','Google Pay','Paytm','BHIM'])}",
    ],
    "refund_status": [
        lambda g: f"{amt(g)} refund for {g.choice(APPS)} order {r(g,10000,99999)} has been {g.choice(['initiated','credited'])} to your {g.choice(['bank account','card','UPI account','wallet'])}.",
        lambda g: f"Your cancellation is complete. {amt(g)} will be refunded to your original payment method within {g.choice([3,5,7])} days. -{g.choice(APPS)}",
    ],
    "otp": [
        lambda g: f"{otp(g)} is the One Time Password for your {g.choice(APPS)} account. Valid for {g.choice([3,5,10,15])} mins. Please do not share it with anyone.",
        lambda g: f"Dear Customer, OTP for txn of {amt(g)} on card ending {r(g,1000,9999)} at {g.choice(MERCHANTS)} is {otp(g)}. Do not disclose to anyone. -{g.choice(BANKS)}",
        lambda g: f"{g.choice(BANKS)}: {otp(g)} is your OTP to log in to mobile banking. Bank staff will never ask for it.",
        lambda g: f"Your verification code for {g.choice(APPS)} is {otp(g)}. If you did not request this, ignore this message.",
        lambda g: f"<#> {otp(g)} is your {g.choice(APPS)} login code. {g.choice(['Do not share it.', 'Never share it.', ''])}".strip(),
        lambda g: f"Use {otp(g)} to verify your email on {g.choice(APPS)}. This code expires in {g.choice([10, 15, 30])} minutes.",
        lambda g: f"OTP {otp(g)} to add beneficiary {g.choice(NAMES)} in your {g.choice(BANKS)} account. Call the bank if not initiated by you.",
        lambda g: f"Aapka {g.choice(APPS)} OTP {otp(g)} hai. Ise kisi ko na batayein.",
        lambda g: f"{otp(g)} - {g.choice(APPS)} delivery OTP. Share it with the delivery partner only after you receive your order.",
        lambda g: f"Your DigiLocker OTP is {otp(g)}. Valid for 10 minutes.",
    ],
    "bank_alert": [
        lambda g: f"{amt(g)} debited from {acct(g)} on {date(g)} to {g.choice(MERCHANTS)}. Avl Bal {amt(g)}. -{g.choice(BANKS)}",
        lambda g: f"Credit Alert: {amt(g)} credited to your account {acct(g)} on {date(g)} by {g.choice(['NEFT','IMPS','RTGS','UPI'])} from {g.choice(NAMES)}. -{g.choice(BANKS)}",
        lambda g: f"Dear Customer, {amt(g)} withdrawn at ATM {g.choice(CITIES).upper()} from {acct(g)} on {date(g)}. Avl bal {amt(g)}.",
        lambda g: f"Txn of {amt(g)} on your {g.choice(BANKS)} Credit Card ending {r(g,1000,9999)} at {g.choice(MERCHANTS)} on {date(g)}. Available limit {amt(g)}.",
        lambda g: f"Your {g.choice(BANKS)} credit card bill of {amt(g)} is due on {date(g)}. Pay via net banking or the mobile app.",
        lambda g: f"Interest of {amt(g)} credited to your savings account {acct(g)}. -{g.choice(BANKS)}",
        lambda g: f"EMI of {amt(g)} for your loan account {acct(g)} has been debited successfully on {date(g)}.",
        lambda g: f"Your {g.choice(BANKS)} debit card ending {r(g,1000,9999)} was used for an online payment of {amt(g)}. If not done by you, block the card in the app.",
        lambda g: f"Salary of {amt(g)} credited to {acct(g)} on {date(g)}. -{g.choice(BANKS)}",
        lambda g: f"Your FD of {amt(g)} has matured and the amount is credited to {acct(g)}. -{g.choice(BANKS)}",
        lambda g: f"Standing instruction of {amt(g)} towards SIP executed on {date(g)} from {acct(g)}.",
        lambda g: f"Your {g.choice(BANKS)} account statement for {g.choice(['Oct','Nov','Dec'])} 2026 has been sent to your registered email.",
        lambda g: f"Your cheque book request for account {acct(g)} has been dispatched. -{g.choice(BANKS)}",
        lambda g: f"Your {g.choice(BANKS)} mobile banking password was reset on {date(g)}. If you did not do this, call the number on the back of your card.",
        lambda g: f"Your KYC with {g.choice(BANKS)} is up to date. No action is needed.",
        lambda g: f"{g.choice(BANKS)}: re-KYC is due for {acct(g)}. Visit your home branch or update it in the official app.",
    ],
    "upi": [
        lambda g: f"Received {amt(g)} from {g.choice(NAMES)} via UPI. UPI Ref No {ref(g)}. -{g.choice(['PhonePe','Paytm','Google Pay','BHIM'])}",
        lambda g: f"Paid {amt(g)} to {g.choice(MERCHANTS)} using UPI. Ref {ref(g)}.",
        lambda g: f"{amt(g)} sent to {g.choice(NAMES).split()[0].lower()}{r(g,1,99)}@{g.choice(['okaxis','okhdfcbank','ybl','paytm','oksbi','ibl'])} from {acct(g)}. UPI Ref {ref(g)}.",
        lambda g: f"Your UPI payment of {amt(g)} to {g.choice(MERCHANTS)} failed. Any amount debited will be refunded in 3-5 working days.",
        lambda g: f"UPI AutoPay of {amt(g)} for {g.choice(['Netflix','Spotify','Hotstar','YouTube Premium','Jio'])} executed on {date(g)}.",
        lambda g: f"{g.choice(NAMES)} has requested {amt(g)} from you on {g.choice(['Google Pay','PhonePe','Paytm'])}. Pay only if you know this person and owe the money.",
        lambda g: f"Refund of {amt(g)} for order {r(g,10000,99999)} credited to your account via UPI. -{g.choice(APPS)}",
        lambda g: f"You received {amt(g)} cashback in your {g.choice(['Paytm','PhonePe','Amazon Pay'])} wallet for paying your electricity bill.",
    ],
    "delivery": [
        lambda g: f"Your {g.choice(APPS)} order #{r(g,100,999)}-{r(g,1000000,9999999)} has been dispatched and will arrive by {g.choice(['Mon','Tue','Wed','Thu','Fri','Sat'])}.",
        lambda g: f"Order {r(g,10000000,99999999)} delivered to {g.choice(['you','your neighbour','security','a family member'])} at {r(g,1,12)}:{r(g,10,59)} {g.choice(['AM','PM'])}. -{g.choice(APPS)}",
        lambda g: f"Out for delivery: your {g.choice(APPS)} package. Our agent {g.choice(NAMES).title()} will deliver it today.",
        lambda g: f"Your {g.choice(['Delhivery','Ekart','Shadowfax','XpressBees','BlueDart','DTDC'])} shipment AWB {r(g,10**10,10**11)} has reached the {g.choice(CITIES)} hub.",
        lambda g: f"We could not deliver your {g.choice(APPS)} order today. We will try again tomorrow. Track it in the app.",
        lambda g: f"Your return pickup for order {r(g,10000,99999)} is scheduled for {date(g)}. -{g.choice(APPS)}",
        lambda g: f"Your food from {g.choice(['Saravana Bhavan','Paradise Biryani','A2B','Behrouz','Haldiram'])} is on the way. Arriving in {r(g,10,45)} mins.",
        lambda g: f"Your gas cylinder refill booking no {r(g,100000,999999)} is confirmed. -{g.choice(['Indane','HP Gas','Bharat Gas'])}",
    ],
    "bill_service": [
        lambda g: f"Your {g.choice(['Airtel','Jio','Vi','BSNL'])} bill of {amt(g)} for {g.choice(['Nov','Dec'])} is generated. Due date {date(g)}.",
        lambda g: f"Recharge of {amt(g)} successful on {r(g,6,9)}XXXXXX{r(g,10,99)}. Validity till {date(g)}.",
        lambda g: f"Your electricity bill for service no {r(g,10**8,10**9)} is {amt(g)}, due on {date(g)}. Pay via the official app or website.",
        lambda g: f"Payment of {amt(g)} received for your {g.choice(['broadband','DTH','postpaid','water'])} bill. Thank you.",
        lambda g: f"Your insurance policy {r(g,10**7,10**8)} premium of {amt(g)} is due on {date(g)}. -{g.choice(['LIC','HDFC Life','ICICI Prudential','SBI Life'])}",
        lambda g: f"Your {g.choice(['Netflix','Spotify','Hotstar','Prime Video'])} subscription renews on {date(g)} for {amt(g)}.",
        lambda g: f"Your FASTag {g.choice(['TN','KA','MH','DL'])}{r(g,1,99):02d}XX{r(g,1000,9999)} was charged {amt(g)} at {g.choice(['Sriperumbudur','Krishnagiri','Kherki Daula','Vashi'])} toll plaza.",
        lambda g: f"Your PAN-Aadhaar link status: linked. -Income Tax Department",
    ],
    "appointment_travel": [
        lambda g: f"Appointment confirmed with Dr. {g.choice(NAMES).title()} on {date(g)} at {r(g,9,12)}:{g.choice(['00','15','30','45'])} AM. -{g.choice(['Apollo','Fortis','Manipal','Kauvery'])} Hospitals",
        lambda g: f"PNR {r(g,10**9,10**10-1)}: Train {r(g,10000,22999)} {g.choice(CITIES)} to {g.choice(CITIES)} on {date(g)}, {g.choice(['CNF','RAC','WL'])} {g.choice(['S','B','A'])}{r(g,1,9)} {r(g,1,72)}.",
        lambda g: f"Flight {g.choice(['6E','AI','UK','QP','SG'])} {r(g,100,999)} {g.choice(['MAA','BLR','DEL','BOM','HYD'])}-{g.choice(['DEL','CCU','COK','GOI','PNQ'])} on {date(g)} departs at {r(g,1,12)}:{r(g,10,59)}. Web check-in is open.",
        lambda g: f"Your bus ticket {g.choice(['TS','KA','TN'])}{r(g,100000,999999)} for {date(g)} is confirmed. Boarding point: {g.choice(CITIES)} central.",
        lambda g: f"Your table for {r(g,2,8)} at {g.choice(['Barbeque Nation','Mainland China','Copper Chimney'])} is confirmed for {date(g)} {r(g,7,10)} PM.",
        lambda g: f"Your exam fee of {amt(g)} has been received. Hall ticket will be issued on {date(g)}.",
        lambda g: f"Reminder: your {g.choice(['passport','driving licence','Aadhaar update'])} appointment is on {date(g)}. Carry original documents.",
    ],
    "official_link": [
        lambda g: f"View your order details at {link(g, g.choice(['Amazon','Flipkart','Myntra','Swiggy','Zomato']))}",
        lambda g: f"Your e-statement is ready. Log in at {link(g, g.choice(['SBI','HDFC Bank','ICICI Bank','Axis Bank']))} to view it.",
        lambda g: f"Check your refund status at {link(g, 'Income Tax')}",
        lambda g: f"Download your updated Aadhaar at {link(g, 'UIDAI')}",
        lambda g: f"Your PF balance is updated. Check passbook at {link(g, 'EPFO')}",
        lambda g: f"Plan details and offers: {link(g, g.choice(['Airtel','Jio']))}",
        lambda g: f"Your ticket is booked. Booking history: {link(g, 'IRCTC')}",
        lambda g: f"Pay challans only on the official portal {link(g, 'Parivahan')}",
        lambda g: f"Thanks for your payment. Receipt: {link(g, g.choice(['Paytm','PhonePe']))}",
        lambda g: f"New episodes are streaming now on {link(g, 'Netflix')}",
        lambda g: f"Your documents are available in {link(g, 'DigiLocker')}",
    ],
    "awareness": [
        lambda g: f"{g.choice(BANKS)} never asks for your OTP, CVV, PIN or password. Do not share them with anyone, even if the caller claims to be from the bank.",
        lambda g: f"Beware of fake {g.choice(['KYC','customs','electricity bill','courier'])} messages. Report fraud on 1930 or cybercrime.gov.in.",
        lambda g: f"Alert: Do not click links in SMS asking you to update {g.choice(['KYC','PAN','Aadhaar'])}. Use only the official app.",
        lambda g: f"Stay safe: government agencies never arrest anyone over a video call.",
        lambda g: f"Do not install screen sharing apps on the advice of unknown callers. -{g.choice(BANKS)}",
    ],
}


def shingles(s, n=5):
    s = " ".join(s.lower().split())
    return {s[i:i + n] for i in range(max(1, len(s) - n + 1))}


def main():
    rng = random.Random(SEED)
    golden = [shingles(json.loads(l)["input"]) for l in open(GOLDEN, encoding="utf-8")] if GOLDEN.exists() else []
    rows, seen, dropped = [], set(), 0
    for cat, temps in T.items():
        for ti, t in enumerate(temps):
            for _ in range(N_PER_TEMPLATE):
                text = " ".join(t(rng).split())
                if text in seen:
                    continue
                seen.add(text)
                sh = shingles(text)
                if any(len(sh & g) / len(sh | g) >= 0.5 for g in golden):
                    dropped += 1
                    continue
                rows.append({"text": text, "label": "not_scam", "category": cat, "template": f"{cat}.{ti}",
                             "synthetic": True})
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(f"{len(rows)} synthetic benign rows ({dropped} dropped as too close to a golden case) -> "
          f"{OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    sys.exit(main())
