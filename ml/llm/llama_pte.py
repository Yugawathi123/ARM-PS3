"""Run the Llama 3.2 1B ExecuTorch program (.pte) on the PC: greedy decoding, stop when the JSON answer is complete.
Desktop reference for the Android LlmEngine (same .pte, same tokenizer, same prompt). Runs in ~/et-env.

    from ml.llm.llama_pte import LlamaPte
    llm = LlamaPte()                     # loads lazily on first generate()
    text, stats = llm.generate(prompt, max_new=220)
"""
import os
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PTE = Path(os.environ.get("YUGA_LLAMA_PTE", Path.home() / "executorch" / "llama3_2_1b_8da4w_emb.pte"))
DEFAULT_TOKENIZER = ROOT / "artifacts" / "android" / "tokenizer.model"
STOP_IDS = {128001, 128008, 128009}          # <|end_of_text|>, <|eom_id|>, <|eot_id|>


def json_end(s):
    """Index just after the first complete top-level JSON object in s, or -1."""
    depth, in_str, esc = 0, False, False
    for i, ch in enumerate(s):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    return -1


class LlamaPte:
    def __init__(self, pte=DEFAULT_PTE, tokenizer=DEFAULT_TOKENIZER):
        self.pte, self.tok_path = Path(pte), Path(tokenizer)
        self.model = self.tok = None
        self.max_len = None
        self.cached = []          # token ids whose keys/values are already in the KV cache (positions 0..n-1)

    def load(self):
        if self.model is not None:
            return
        import torch  # noqa: F401
        from executorch.extension.pybindings.portable_lib import _load_for_executorch
        from executorch.extension.llm.custom_ops import custom_ops  # noqa: F401  (sdpa_with_kv_cache)
        from executorch.kernels import quantized  # noqa: F401
        from pytorch_tokenizers import CppTiktoken, TiktokenTokenizer
        t0 = time.perf_counter()
        # encode with the C++ tokenizer = the code the Android runtime uses. It reads <|eot_id|> etc. in the prompt
        # as special tokens (the Python TiktokenTokenizer does not, unless allowed_special="all"). Decode with the
        # Python one (same vocabulary).
        self.cpp = CppTiktoken()
        self.cpp.load(str(self.tok_path))
        self.tok = TiktokenTokenizer(str(self.tok_path))
        self.model = _load_for_executorch(str(self.pte))
        self.max_len = int(self.model.run_method("get_max_seq_len", ())[0])
        self.load_ms = (time.perf_counter() - t0) * 1e3

    def encode(self, s):
        return list(self.cpp.encode(s, 0, 0))

    def _step(self, ids, pos):
        import torch
        out = self.model.forward((torch.tensor([ids], dtype=torch.long), torch.tensor([pos], dtype=torch.long)))[0]
        return int(out[0, -1].argmax()) if out.dim() == 3 else int(out[0].argmax())

    def warm(self, static_prefix):
        """Prefill the part of the prompt that never changes (system prompt + example) once. Later calls whose prompt
        starts with these tokens only prefill the rest, from position len(static_prefix)."""
        self.load()
        ids = self.encode(static_prefix)
        t0 = time.perf_counter()
        self._step(ids, 0)
        self.cached = ids
        return {"n_static": len(ids), "prefill_ms": round((time.perf_counter() - t0) * 1e3, 1)}

    def generate(self, prompt, prefix="", max_new=220, deadline_ms=None, static_prefix=None):
        """prompt: full chat prompt that already ends with `prefix` (the forced start of the answer).
        static_prefix: the constant start of `prompt`; with warm() it is not computed again.
        Returns (prefix + generated text, stats)."""
        self.load()
        if static_prefix is not None:
            assert prompt.startswith(static_prefix)
            head = self.encode(static_prefix)
            ids = self.encode(prompt)
            assert ids[:len(head)] == head, "static prefix does not tokenise as a prefix of the prompt"
            if self.cached != head:
                self.warm(static_prefix)
            start = len(head)
        else:
            ids, start = self.encode(prompt), 0
            self.cached = []
        max_new = min(max_new, self.max_len - len(ids))
        if max_new <= 0:
            return prefix, {"n_prompt": len(ids), "n_gen": 0, "stop": "context_full", "prefill_ms": 0, "decode_ms": 0}
        t0 = time.perf_counter()
        nxt = self._step(ids[start:], start)          # positions after `start` overwrite older requests' cache
        t1 = time.perf_counter()
        out, pos, stop = [], len(ids), "max_new"
        while True:
            if nxt in STOP_IDS:
                stop = "eos"
                break
            out.append(nxt)
            end = json_end(prefix + self.tok.decode(out))
            if end >= 0:
                stop = "json_complete"
                break
            if len(out) >= max_new:
                break
            if deadline_ms and (time.perf_counter() - t0) * 1e3 > deadline_ms:
                stop = "deadline"
                break
            nxt = self._step([nxt], pos)
            pos += 1
        t2 = time.perf_counter()
        text = prefix + self.tok.decode(out)
        if stop == "json_complete":
            text = text[:end]      # the last token can carry characters after "}" (e.g. "}<" before <|eot_id|>)
        return text, {
            "n_prompt": len(ids), "n_prefilled": len(ids) - start, "n_gen": len(out), "stop": stop,
            "prefill_ms": round((t1 - t0) * 1e3, 1), "decode_ms": round((t2 - t1) * 1e3, 1),
            "decode_tok_s": round(len(out) / max(t2 - t1, 1e-9), 1)}


    # ------------------------------------------------------------------------------------------ guided generation
    def _free(self, pos, nxt, stop_at, max_tok, t0, deadline_ms):
        """Let the model write free text from KV position `pos` (its first token, nxt, is already chosen) until a
        character in `stop_at` would appear. Returns (text, pending, pos, n_tokens, why):
          text    = everything the model wrote before the stop character
          pending = the part of `text` that is NOT yet in the KV cache (the start of the token that was cut);
                    the caller must force it in front of the next fixed text."""
        out = []
        while True:
            if nxt in STOP_IDS:
                return self.tok.decode(out), "", pos, len(out), "eos"
            done = self.tok.decode(out)
            new = self.tok.decode(out + [nxt])[len(done):]
            cut = min([new.find(c) for c in stop_at if c in new], default=-1)
            if cut >= 0:
                return done + new[:cut], new[:cut], pos, len(out) + 1, "stop_char"
            out.append(nxt)
            if len(out) >= max_tok:
                return self.tok.decode(out), "", pos, len(out), "max_tok"
            if deadline_ms and (time.perf_counter() - t0) * 1e3 > deadline_ms:
                return self.tok.decode(out), "", pos, len(out), "deadline"
            nxt = self._step([nxt], pos)
            pos += 1

    def _force(self, text, pos):
        t = self.encode(text)
        return self._step(t, pos), pos + len(t)

    def generate_guided(self, prompt, reason_ids, static_prefix=None, deadline_ms=None, headline_start=""):
        """Guided JSON generation (the runner writes the structure, the model writes the values).
        `prompt` ends with '{"headline": "'. For each id in reason_ids the runner writes
        '{"signal_id": "<id>", "text": "' and the model writes the text. Then the model writes the action id list.
        Returns (completion string, stats). The validator still checks everything."""
        self.load()
        t0 = time.perf_counter()
        start = 0
        ids = self.encode(prompt)
        if static_prefix is not None:
            head = self.encode(static_prefix)
            assert ids[:len(head)] == head, "static prefix does not tokenise as a prefix of the prompt"
            if self.cached != head:
                self.warm(static_prefix)
            start = len(head)
        else:
            self.cached = []
        nxt = self._step(ids[start:], start)
        pos = len(ids)
        t_prefill = time.perf_counter()
        gen, stops = 0, []
        headline, pending, pos, n, why = self._free(pos, nxt, '"\n', 40, t0, deadline_ms)
        headline = headline_start + headline          # `prompt` already ends with headline_start
        gen += n
        stops.append(why)
        reasons = []
        for k, rid in enumerate(reason_ids):
            fixed = ('", "reasons": [' if k == 0 else '"}, ') + '{"signal_id": "' + rid + '", "text": "'
            nxt, pos = self._force(pending + fixed, pos)
            text, pending, pos, n, why = self._free(pos, nxt, '"\n', 60, t0, deadline_ms)
            gen += n
            stops.append(why)
            reasons.append((rid, text))
        fixed = '"}], "action_ids": ["' if reason_ids else '", "reasons": [], "action_ids": ["'
        nxt, pos = self._force(pending + fixed, pos)
        acts, pending, pos, n, why = self._free(pos, nxt, "]\n", 40, t0, deadline_ms)
        gen += n
        stops.append(why)
        t_end = time.perf_counter()
        return assemble(headline, reasons, acts), {
            "n_prompt": len(ids), "n_prefilled": len(ids) - start, "n_gen": gen, "stops": stops,
            "prefill_ms": round((t_prefill - t0) * 1e3, 1), "decode_ms": round((t_end - t_prefill) * 1e3, 1),
            "decode_tok_s": round(gen / max(t_end - t_prefill, 1e-9), 1)}


    def generate_two_call(self, prompt, deadline_ms=None, headline_start=""):
        """The flow the Android app uses with ExecuTorch 1.4.0's LlmModule (generate / stop / resetContext only):
        call 1: full prompt -> model writes the headline until '"';
        call 2: resetContext, full prompt + headline + '", "reasons": [], "action_ids": ["' -> model writes the
        action ids until ']'. Both calls prefill the whole prompt (no KV reuse), so this is the slow, safe path.
        Headline-only mode (no Llama reasons). Returns (completion, stats)."""
        self.load()
        self.cached = []
        t0 = time.perf_counter()
        ids = self.encode(prompt)
        nxt = self._step(ids, 0)
        t1 = time.perf_counter()
        head, _, _, n1, why1 = self._free(len(ids), nxt, '"\n', 40, t0, deadline_ms)
        t2 = time.perf_counter()
        ids2 = self.encode(prompt + safe_for_prompt(head) + GUIDED_NO_REASONS)
        nxt = self._step(ids2, 0)
        t3 = time.perf_counter()
        acts, _, _, n2, why2 = self._free(len(ids2), nxt, "]\n", 40, t0, deadline_ms)
        t4 = time.perf_counter()
        pre, dec = (t1 - t0) + (t3 - t2), (t2 - t1) + (t4 - t3)
        return assemble(headline_start + head, [], acts), {
            "n_prompt": len(ids), "n_prefilled": len(ids) + len(ids2), "n_gen": n1 + n2, "stops": [why1, why2],
            "prefill_ms": round(pre * 1e3, 1), "decode_ms": round(dec * 1e3, 1),
            "decode_tok_s": round((n1 + n2) / max(dec, 1e-9), 1)}


GUIDED_NO_REASONS = '", "reasons": [], "action_ids": ["'


def safe_for_prompt(s):
    """Model text that is put back into a prompt must not form chat-control markers (see explain_v2._one_line)."""
    return s.replace("<|", "< |").replace("|>", "| >")


def assemble(headline, reasons, acts_inner):
    """The completion text from the guided parts, exactly as the model wrote each value (no cleaning: a stray
    backslash or control character makes the JSON invalid and the validator rejects it). acts_inner is what the
    model wrote after '["' up to the closing ']'."""
    body = '{"headline": "' + headline + '", "reasons": ['
    body += ", ".join('{"signal_id": "' + i + '", "text": "' + t + '"}' for i, t in reasons)
    return body + '], "action_ids": ["' + acts_inner + "]}"
