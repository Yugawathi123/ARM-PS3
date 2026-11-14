import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from engine.analyze import analyze
from engine.explain import explain

ev = analyze("URGENT: Your bank account will be suspended today. Verify at http://secure-bank-verify.top/login")

cases = {
    "good":         ("This message pressures you to act urgently and links to a suspicious site. Do not click it.", "success"),
    "contradiction":("This message looks safe and legitimate.", "validation_rejected"),
    "hallucinated": ("This links to paypal-login.com and asks for your password.", "validation_rejected"),
    "brand":        ("This message imitates PayPal to steal your login.", "validation_rejected"),
    "empty":        ("", "validation_rejected"),
}
for name, (output, expected) in cases.items():
    got = explain(analyze(ev["extracted_entities"]["urls"][0] and
                          "URGENT: Your bank account will be suspended today. Verify at http://secure-bank-verify.top/login"),
                  llm_fn=lambda p, o=output: o)["explanation"]["generator_status"]
    print("PASS" if got == expected else "FAIL", name, got)
    