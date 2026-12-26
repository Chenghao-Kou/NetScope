"""深挖 intel_assets.json 中单条超大记录的字段构成。"""
import json
import os

p = os.path.expandvars(r"%APPDATA%\NetScope\intel_assets.json")
with open(p, "r", encoding="utf-8") as f:
    data = json.load(f)
rec = data["records"]["192.168.0.102"]
print("record keys:", list(rec.keys()))
for k, v in rec.items():
    s = len(json.dumps(v, ensure_ascii=False))
    extra = ""
    if isinstance(v, list):
        extra = f"list len={len(v)}"
    elif isinstance(v, dict):
        extra = f"dict keys={list(v.keys())[:12]}"
    elif isinstance(v, str):
        extra = "str len=" + str(len(v)) + " preview=" + repr(v[:150])
    print(f"  {k}: {s} bytes  {extra}")

for k, v in sorted(rec.items(), key=lambda kv: -len(json.dumps(kv[1], ensure_ascii=False)))[:4]:
    print(f"\n=== drilling {k} ===")
    if isinstance(v, list) and v:
        print("  item count:", len(v))
        sizes = [len(json.dumps(x, ensure_ascii=False)) for x in v]
        print("  item sizes min/median/max/sum:", min(sizes), sorted(sizes)[len(sizes)//2], max(sizes), sum(sizes))
        print("  top 8 item sizes (idx, bytes):", sorted(enumerate(sizes), key=lambda x: -x[1])[:8])
        if isinstance(v[0], dict):
            print("  item[0] keys:", list(v[0].keys()))
            for ik in v[0]:
                total = sum(len(json.dumps(x.get(ik), ensure_ascii=False)) for x in v if isinstance(x, dict))
                if total > 5000:
                    sample_val = v[0].get(ik)
                    print(f"    subkey {ik!r} total bytes: {total}, sample type={type(sample_val).__name__}, preview={repr(str(sample_val)[:200])}")
    elif isinstance(v, dict):
        sub = sorted(((sk, len(json.dumps(sv, ensure_ascii=False))) for sk, sv in v.items()), key=lambda x: -x[1])
        print("  subkeys by size (top 10):", sub[:10])
        for sk, sv in v.items():
            if isinstance(sv, list) and len(sv) > 3:
                print(f"    {sk} list len={len(sv)} last item keys={list(sv[-1].keys()) if isinstance(sv[-1], dict) else type(sv[-1])}")
