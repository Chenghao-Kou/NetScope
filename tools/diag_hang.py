"""卡死现场辅助诊断：分析 intel_assets.json 体积来源与结构异常。"""
import collections
import json
import os

p = os.path.expandvars(r"%APPDATA%\NetScope\intel_assets.json")
print("size bytes:", os.path.getsize(p), "mtime:", os.path.getmtime(p))
with open(p, "r", encoding="utf-8") as f:
    data = json.load(f)

print("top type:", type(data).__name__)
if isinstance(data, dict):
    print("top keys:", list(data.keys())[:30])
    for k, v in data.items():
        if isinstance(v, (dict, list)):
            print(f"  key {k!r}: {type(v).__name__} len={len(v)}")

hosts = data.get("hosts", data) if isinstance(data, dict) else data
if isinstance(hosts, dict):
    items = list(hosts.items())
elif isinstance(hosts, list):
    items = [(str(i), h) for i, h in enumerate(hosts)]
else:
    items = []

print("num hosts:", len(items))
port_counts = []
total_ports = 0
port_freq = collections.Counter()
dup_hosts = 0
field_sizes = collections.Counter()
sample_shown = False

for k, v in items:
    if not isinstance(v, dict):
        continue
    if not sample_shown:
        print("sample host key:", k, "fields:", {fk: (type(fv).__name__, len(fv) if isinstance(fv, (list, dict, str)) else fv) for fk, fv in v.items()})
        sample_shown = True
    for fk, fv in v.items():
        try:
            field_sizes[fk] += len(json.dumps(fv, ensure_ascii=False))
        except Exception:
            pass
    ps = v.get("ports", [])
    if isinstance(ps, dict):
        ps = list(ps.values())
    port_counts.append((len(ps), v.get("ip", k), v.get("hostname", ""), v.get("last_seen", v.get("updated_at", ""))))
    total_ports += len(ps)
    sigs = []
    for pt in ps:
        if isinstance(pt, dict):
            proto = pt.get("proto", pt.get("protocol"))
            port = pt.get("port")
            sigs.append((port, proto))
            port_freq[(port, proto)] += 1
    if len(sigs) != len(set(sigs)):
        dup_hosts += 1

port_counts.sort(reverse=True)
print("total port entries:", total_ports)
print("hosts with duplicate (port,proto):", dup_hosts)
print("top 15 hosts by port count (count, ip, hostname, last_seen):")
for row in port_counts[:15]:
    print("  ", row)
print("top 25 (port, proto) frequency:", port_freq.most_common(25))
print("bytes contributed per host field:", field_sizes.most_common(20))

# 顶层非 hosts 字段体积
if isinstance(data, dict):
    for k, v in data.items():
        if k != "hosts":
            s = len(json.dumps(v, ensure_ascii=False))
            print(f"top-level {k!r} json bytes: {s}")
