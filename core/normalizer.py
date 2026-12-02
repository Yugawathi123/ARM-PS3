import re
import unicodedata

ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)

URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"']+")
BARE_RE = re.compile(
    r"(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\."
    r"(?:com|net|org|in|co|io|top|xyz|club|click|info|biz|online|site|live|app|me|tk|ml|gq|ly|gl|is|cc)"
    r"(?:/[^\s<>\"']*)?(?![a-z0-9-])"
)
PHONE_RE = re.compile(r"(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{9}(?!\d)")
TRAIL = ".,;:!?)\"'"


def normalize(raw):
    text = unicodedata.normalize("NFKC", str(raw)).translate(ZERO_WIDTH)
    return re.sub(r"\s+", " ", text).strip()


def extract_urls(text):
    found = [m.group(0).rstrip(TRAIL) for m in URL_RE.finditer(text)]
    rest = URL_RE.sub(" ", text)
    found += [m.group(0).rstrip(TRAIL) for m in BARE_RE.finditer(rest)]
    return list(dict.fromkeys(found))


def extract_phones(text):
    return list(dict.fromkeys(m.group(0) for m in PHONE_RE.finditer(text)))


def classify_input(text, urls):
    # a single token that is a URL -> URL mode, otherwise treat as a message
    return "url" if (" " not in text and len(urls) == 1) else "sms"