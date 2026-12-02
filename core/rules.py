import re
import ipaddress
from urllib.parse import urlparse
import tldextract

_tld = tldextract.TLDExtract(suffix_list_urls=())

BRANDS = {
    "paypal": {"paypal.com"}, "amazon": {"amazon.com", "amazon.in", "amazon.co.uk"},
    "google": {"google.com", "google.co.in"}, "microsoft": {"microsoft.com", "live.com", "office.com"},
    "apple": {"apple.com", "icloud.com"}, "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com"}, "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "sbicard.com"},
    "hdfcbank": {"hdfcbank.com"}, "icicibank": {"icicibank.com"}, "axisbank": {"axisbank.com"},
    "paytm": {"paytm.com"}, "phonepe": {"phonepe.com"}, "flipkart": {"flipkart.com"},
    "irctc": {"irctc.co.in"}, "chase": {"chase.com"}, "dhl": {"dhl.com"}, "fedex": {"fedex.com"},
}
OFFICIAL_DOMAINS = set().union(*BRANDS.values())

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy",
              "shorturl.at", "tiny.cc", "ow.ly", "t.ly"}

SUSPICIOUS_TLDS = (".xyz", ".top", ".club", ".work", ".click", ".gq", ".tk", ".ml", ".cf", ".ga")
URL_KEYWORDS = ("login", "verify", "update", "secure", "account", "bank", "signin",
                "confirm", "password", "wallet", "payment", "suspend", "recover", "validate")

HARD_RULES = {
    "rule_urgent_suspension_with_link", "rule_credential_request_with_link",
    "rule_authority_impersonation_arrest", "rule_advance_fee_prize",
    "rule_brand_impersonation", "rule_mixed_script_host",
}

CONFUSABLES = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "@": "a", "$": "s"})

NEGATED = re.compile(r"\b(do not|don't|dont|never|not)\s+(share|disclose|give|reveal|tell)\b[^.]*", re.I)
URGENT = re.compile(r"urgent|immediately|immediate action|within \d+ ?(hours?|hrs?|minutes?)|"
                    r"today only|last warning|final notice|act now|\btoday\b", re.I)
SUSPEND = re.compile(r"suspend|blocked|deactivat|disabled|closed|terminat|expire|freez|frozen|disconnect", re.I)
CRED_REQUEST = re.compile(r"\b(enter|share|send|provide|submit|reply with|confirm)\b[^.]{0,40}"
                          r"\b(otp|password|passcode|cvv|pin|aadhaar|aadhar|card number)\b", re.I)
KYC_REQUEST = re.compile(r"\b(update|complete|verify|renew)\b[^.]{0,25}"
                         r"\b(kyc|pan|aadhaar|aadhar|bank account|account details)\b", re.I)
AUTH = re.compile(r"\b(cbi|police|customs|narcotics|income tax|trai|enforcement directorate|cyber ?crime|ncb)\b", re.I)
AUTH_THREAT = re.compile(r"\b(arrest|warrant|digital arrest|legal action|money laundering)\b|"
                         r"case (has been |is )?(registered|filed)", re.I)
PRIZE = re.compile(r"\b(won|winner|lottery|lucky draw|prize|jackpot|congratulations)\b", re.I)
FEE = re.compile(r"\b(processing|registration|claim|clearance|delivery|customs) (fee|charge)s?\b|"
                 r"\bpay (a |the )?(small )?(fee|charge|tax)\b", re.I)


def text_rules(text, has_unverified_link):
    t = NEGATED.sub(" ", text)
    s = []
    if URGENT.search(t) and SUSPEND.search(t):
        s.append("rule_urgent_suspension_match")
        if has_unverified_link:
            s.append("rule_urgent_suspension_with_link")
    if CRED_REQUEST.search(t) or KYC_REQUEST.search(t):
        s.append("rule_credential_request_match")
        if has_unverified_link:
            s.append("rule_credential_request_with_link")
    if AUTH.search(t) and AUTH_THREAT.search(t):
        s.append("rule_authority_impersonation_arrest")
    if PRIZE.search(t) and FEE.search(t):
        s.append("rule_advance_fee_prize")
    return s


def host_and_registered(url):
    try:
        host = (urlparse(url if "://" in url else "http://" + url).hostname or "").lower()
    except ValueError:
        return "", ""
    if host.startswith("www."):
        host = host[4:]
    return host, _tld(host).registered_domain


def _brand_hit(host, reg):
    tokens = [t for t in re.split(r"[.\-_]", host.translate(CONFUSABLES)) if t]
    for brand, official in BRANDS.items():
        hit = brand in tokens or (len(brand) >= 6 and any(brand in t for t in tokens))
        if hit and reg not in official:
            return brand
    return None


def url_rules(url):
    host, reg = host_and_registered(url)
    s = []
    if not host:
        return s
    try:
        ipaddress.ip_address(host)
        s.append("rule_ip_host")
    except ValueError:
        pass
    letters = [c for c in host if c.isalpha()]
    if any(ord(c) > 127 for c in letters) and any(c.isascii() for c in letters):
        s.append("rule_mixed_script_host")
    if "xn--" in host:
        s.append("rule_punycode_host")
    if _brand_hit(host, reg):
        s.append("rule_brand_impersonation")
    if host.endswith(SUSPICIOUS_TLDS) and any(k in url.lower() for k in URL_KEYWORDS):
        s.append("rule_suspicious_tld_with_keyword")
    if reg in SHORTENERS:
        s.append("rule_url_shortener")
    return s