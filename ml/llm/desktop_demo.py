"""Desktop demo with the Hugging Face Llama stand-in. Run: python -m ml.llm.desktop_demo"""
from core.analyze import analyze
from core.explain import explain, LABELS
from ml.llm.llm_standin import llm_fn

print("Threat assistant demo. Empty line to quit.")
while True:
    s = input("\nInput: ")
    if not s.strip():
        break
    ev = explain(analyze(s), llm_fn=llm_fn)
    p = ev["policy_evaluation"]
    e = ev["explanation"]
    print(f"[{LABELS[p['verdict']]}]  score={p['aggregate_risk_score']}")
    print(e["summary_text"])
    print("status:", e["generator_status"])