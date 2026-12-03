"""Entities in a message (arch 4.1): phones, UPI ids, e-mail addresses, amounts. URLs come from
core.rule_engine.extract_links. The Llama validator (Phase 5) checks that every number, amount, UPI id, domain
and brand in an explanation appears here, and the history screen (Phase 6) masks OTPs and account numbers."""
import re

PHONE = re.compile(r"(?<![\w+])(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)|(?<![\w+])\+\d{1,3}[\s-]?\d{6,12}(?!\d)|"
                   r"\b(?:1800|1860)[\s-]?\d{3}[\s-]?\d{3,4}\b|\b1930\b|\b19\d{2}\b(?=\D{0,12}(?:helpline|call))")
EMAIL = re.compile(r"\b[\w.+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+\b", re.I)
UPI = re.compile(r"\b[\w.-]{2,64}@[a-z][a-z0-9]{1,19}\b(?!\.\w|[\w@])", re.I)
AMOUNT = re.compile(r"(?:₹|\brs\.?|\binr)\s?\d[\d,]*(?:\.\d{1,2})?|\b\d[\d,]*(?:\.\d{1,2})?\s?(?:/-|rs\b|rupees\b)", re.I)


def _uniq(xs):
    return list(dict.fromkeys(xs))


def extract(text):
    emails = _uniq(m.group(0) for m in EMAIL.finditer(text))
    return {
        "phones": _uniq(re.sub(r"[\s-]", "", m.group(0)) for m in PHONE.finditer(text)),
        "upi_ids": _uniq(m.group(0) for m in UPI.finditer(text) if m.group(0) not in emails),
        "emails": emails,
        "amounts": _uniq(m.group(0).strip() for m in AMOUNT.finditer(text)),
    }
