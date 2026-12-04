"""Step 2 of the Llama evaluation (~/et-env): generate an explanation for every bundle with the .pte, validate it,
and report JSON-valid rate, validator pass rate, rejection reasons and PC latency.

Bundles are split by a hash of the case id: "dev" (1/3) may be looked at while writing the prompt; "test" (2/3) is
only for the reported numbers. Latency is measured on THIS PC (x86, ExecuTorch XNNPACK on CPU), not on a phone.

Run: ~/et-env/bin/python ml/llm/eval_llama.py [--part dev|test|all] [--limit N]
        [--no-cache | --android-flow] [--llm-reasons] [--all-verdicts]
  default        guided generation, headline + actions, KV prefix cache (static prompt computed once)
  --no-cache     same, but every request prefills the whole prompt
  --android-flow the two-call flow of the Kotlin app (ExecuTorch 1.4.0 LlmModule: generate/stop/resetContext)
  --revalidate   re-check the stored outputs of that mode with the current validator (no model run)
  --bundles F --tag T  another bundle file (e.g. artifacts/llm/bundles_injection.jsonl, tag "injection")
  --llm-reasons  Llama also writes the reason sentences (off by default, see core/explain_v2.LLM_REASONS)
  -> ml/eval/results/llama_explainer_<tag>.json and artifacts/llm/generations_<tag>.jsonl
"""
import hashlib
import json
import statistics
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from core import explain_v2 as X              # noqa: E402
from ml.llm.llama_pte import LlamaPte          # noqa: E402

BUNDLES = ROOT / "artifacts" / "llm" / "bundles.jsonl"


def part_of(case_id):
    return "dev" if int(hashlib.sha256(case_id.encode()).hexdigest(), 16) % 3 == 0 else "test"


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))] if xs else None


def main():
    arg = lambda k, d: sys.argv[sys.argv.index(k) + 1] if k in sys.argv else d
    part, limit, use_cache = arg("--part", "dev"), int(arg("--limit", "0")), "--no-cache" not in sys.argv
    llm_reasons = "--llm-reasons" in sys.argv          # default: headline + actions only (X.LLM_REASONS)
    android_flow = "--android-flow" in sys.argv        # the two-call flow of the Kotlin LlmEngineV2 (no KV reuse)
    assert not (android_flow and llm_reasons), "--android-flow is headline-only"
    use_cache = use_cache and not android_flow
    bundles = Path(arg("--bundles", BUNDLES))
    rows = [json.loads(l) for l in open(bundles, encoding="utf-8")]
    rows = [r for r in rows if part == "all" or part_of(r["id"]) == part]
    rows = [r for r in rows if X.llm_applicable(r["ev"])] if "--all-verdicts" not in sys.argv else rows
    if limit:
        rows = rows[:limit]
    tag = part + ("_android" if android_flow else "" if use_cache else "_nocache") + ("_llmreasons" if llm_reasons else "") + \
        ("_allverdicts" if "--all-verdicts" in sys.argv else "")
    if "--tag" in sys.argv:                            # another bundle set (e.g. the Phase 7 injection set)
        tag = arg("--tag", "") + ("_android" if android_flow else "")
    gen_file = ROOT / "artifacts" / "llm" / f"generations_{tag}.jsonl"
    revalidate = "--revalidate" in sys.argv          # re-check stored outputs with the current validator, no model
    out_dir = ROOT / "ml" / "eval" / "results"
    if revalidate:
        stored = {g["id"]: g for g in map(json.loads, open(gen_file, encoding="utf-8"))}
        old = json.load(open(out_dir / f"llama_explainer_{tag}.json"))
        assert all(r["id"] in stored for r in rows), "stored generations do not cover these bundles"
        assert old["prompt_version"] == X.PROMPT_VERSION, "stored outputs come from another prompt version"
        L, load_ms, warm = None, old["load_ms"], old["static_prefix"]
    else:
        L = LlamaPte()
        t0 = time.perf_counter()
        L.load()
        load_ms = (time.perf_counter() - t0) * 1e3
        sp = X.static_prefix()
        warm = L.warm(sp) if use_cache else None
    gens, status, by_verdict, lat = [], Counter(), {}, {"prefill_ms": [], "decode_ms": [], "total_ms": [],
                                                      "n_gen": [], "n_prefilled": [], "decode_tok_s": []}
    for r in rows:
        assert r["chat_prompt"] == X.chat_prompt(r["ev"]), "bundles are stale: rerun ml/llm/make_bundles.py"
        if revalidate:
            assert stored[r["id"]]["user_prompt"] == r["user_prompt"], r["id"]
            out, st = stored[r["id"]]["output"], stored[r["id"]]["stats"]
        elif android_flow:
            out, st = L.generate_two_call(r["chat_prompt"], headline_start=X.headline_start(r["ev"]))
        else:
            out, st = L.generate_guided(r["chat_prompt"], X.reason_ids(r["ev"], llm_reasons),
                                        static_prefix=sp if use_cache else None,
                                        headline_start=X.headline_start(r["ev"]))
        total = st["prefill_ms"] + st["decode_ms"]
        v = X.validate(out, r["ev"], elapsed_ms=0, llm_reasons=llm_reasons)          # PC timing is not the phone's: deadline judged separately
        status[v["status"]] += 1
        by_verdict.setdefault(r["verdict"], Counter())[v["status"]] += 1
        for k in ("prefill_ms", "decode_ms", "n_gen", "n_prefilled", "decode_tok_s"):
            lat[k].append(st[k])
        lat["total_ms"].append(total)
        gens.append({"id": r["id"], "part": part_of(r["id"]), "verdict": r["verdict"], "input": r["input"],
                     "headline": v["text"]["headline"] if v["status"] == "validated" and isinstance(v.get("text"), dict) else None,
                     "user_prompt": r["user_prompt"], "output": out, "status": v["status"], "error": v["error"],
                     "stats": st})
        print(f"{r['id']:34s} {r['verdict']:15s} {v['status']:17s} {total:7.0f} ms  {out[:110]!r}", flush=True)
    n = len(rows)
    res = {"part": part, "n": n, "llm_reasons": llm_reasons, "android_flow": android_flow,
           "pte": old["pte"] if revalidate else str(L.pte.name), "revalidated": revalidate, "prompt_version": X.PROMPT_VERSION,
           "kv_prefix_cache": use_cache, "load_ms": round(load_ms), "static_prefix": warm,
           "json_valid_rate": round(1 - status["rejected_json"] / n, 4) if n else None,
           "validated_rate": round(status["validated"] / n, 4) if n else None,
           "status": dict(status), "by_verdict": {k: dict(v) for k, v in by_verdict.items()},
           "bundles": str(bundles.relative_to(ROOT)) if bundles.is_relative_to(ROOT) else str(bundles),
           "latency_pc": {k: {"median": statistics.median(v), "p95": pct(v, 0.95), "max": max(v)}
                          for k, v in lat.items() if v},
           "note": "latency measured on the development PC (x86 CPU, XNNPACK), not on a phone"}
    json.dump(res, open(out_dir / f"llama_explainer_{tag}.json", "w"), indent=1)
    with open(gen_file, "w", encoding="utf-8") as f:
        for g in gens:
            f.write(json.dumps(g, ensure_ascii=False) + "\n")
    print(json.dumps({k: res[k] for k in ("n", "json_valid_rate", "validated_rate", "status", "latency_pc")},
                     indent=1))


if __name__ == "__main__":
    main()
