import torch
from transformers import AutoTokenizer, AutoModelForCausalLM

MODEL = "meta-llama/Llama-3.2-1B-Instruct"
_tok = AutoTokenizer.from_pretrained(MODEL)
_model = AutoModelForCausalLM.from_pretrained(MODEL, torch_dtype=torch.bfloat16)
_model.eval()


def llm_fn(prompt):
    msgs = [{"role": "user", "content": prompt}]
    ids = _tok.apply_chat_template(msgs, add_generation_prompt=True, return_tensors="pt")
    with torch.no_grad():
        out = _model.generate(ids, max_new_tokens=70, do_sample=False)
    return _tok.decode(out[0][ids.shape[1]:], skip_special_tokens=True).strip()