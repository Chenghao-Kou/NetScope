"""多语言词典覆盖率与质量检查：
1) 合并各 i18n_en_* 模块，检查重复键与“把非空中文翻成空串”的危险条目；
2) 扫描 netscope/ 下全部非 docstring 中文字符串（独立字面量 + f-string 模板），
   按“整句词典 / 模板词典 / 分段术语”依次判定是否已被翻译；
3) 输出未覆盖条目（按文件汇总），并给出覆盖率百分比。
用法：.venv/Scripts/python.exe -X utf8 tools/i18n_coverage.py [--show 40]
"""
from __future__ import annotations

import argparse
import ast
import json
import pathlib
import re
import sys
from collections import Counter, defaultdict

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
CJK = re.compile(r"[\u4e00-\u9fff]")


def load_dicts():
    sys.path.insert(0, str(ROOT))
    from netscope import i18n, i18n_en

    i18n.prepare_translations(force=True)
    return i18n, i18n_en


def doc_ids(tree):
    ids = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
                ids.add(id(body[0].value))
    return ids


def template_of(node: ast.JoinedStr) -> str:
    parts = []
    for v in node.values:
        if isinstance(v, ast.Constant) and isinstance(v.value, str):
            parts.append(v.value)
        elif isinstance(v, ast.FormattedValue):
            parts.append("{}")
    return "".join(parts)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--show", type=int, default=40)
    args = ap.parse_args()

    i18n, i18n_en = load_dicts()
    print(f"TRANSLATIONS={len(i18n.TRANSLATIONS)} TEMPLATES={len(i18n.TEMPLATES)} SEGMENTS={len(i18n.SEGMENTS)}")

    # 危险条目检查：非空中文被翻成空串
    bad = [(k, v) for k, v in i18n.TRANSLATIONS.items() if k.strip() and isinstance(v, str) and not v.strip()]
    print(f"empty-translation entries (dangerous): {len(bad)}")
    for k, _ in bad[:20]:
        print("   ", repr(k))

    # 重复键检查
    from netscope import i18n_en_core, i18n_en_pages

    for mod in (i18n_en_core, i18n_en_pages):
        for name in ("TRANSLATIONS", "TEMPLATES", "SEGMENTS"):
            src_path = pathlib.Path(mod.__file__)
            tree = ast.parse(src_path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Dict):
                    keys = [k.value for k in node.keys if isinstance(k, ast.Constant) and isinstance(k.value, str)]
                    if not keys:
                        continue
                    d = {k: c for k, c in Counter(keys).items() if c > 1}
                    if d:
                        print(f"DUPLICATE in {src_path.name} ({len(d)}): {list(d)[:12]}")

    # 扫描源码
    missing_plain: dict[str, list[str]] = defaultdict(list)
    missing_tpl: dict[str, list[str]] = defaultdict(list)
    total = covered = 0
    checks = json.loads((ROOT / ".i18n_standalone_by_file.json").read_text(encoding="utf-8")) if (ROOT / ".i18n_standalone_by_file.json").exists() else {}

    seen_plain: dict[str, set[str]] = defaultdict(set)
    seen_tpl: dict[str, set[str]] = defaultdict(set)
    for p in sorted((ROOT / "netscope").rglob("*.py")):
        if p.name.startswith("i18n"):
            continue
        rel = str(p.relative_to(ROOT)).replace("\\", "/")
        src = p.read_text(encoding="utf-8")
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        dids = doc_ids(tree)
        frag_ids = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.JoinedStr):
                for v in node.values:
                    if isinstance(v, ast.Constant):
                        frag_ids.add(id(v))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in dids and CJK.search(node.value) and id(node) not in frag_ids:
                s = node.value
                if s in seen_plain[rel]:
                    continue
                seen_plain[rel].add(s)
                total += 1
                if i18n._lookup_exact(s) is not None:
                    covered += 1
                elif s in i18n.SEGMENTS or (i18n._SEG_PATTERN is not None and _full_seg_covered(i18n, s)):
                    covered += 0.5
                else:
                    missing_plain[rel].append(s)
            elif isinstance(node, ast.JoinedStr):
                t = template_of(node)
                if not CJK.search(t):
                    continue
                if t in seen_tpl[rel]:
                    continue
                seen_tpl[rel].add(t)
                total += 1
                if t in i18n.TEMPLATES:
                    covered += 1
                elif _template_coverable(i18n, t):
                    covered += 0.5
                else:
                    missing_tpl[rel].append(t)

    print(f"\n=== coverage: {covered:.1f}/{total} = {covered/max(1,total)*100:.1f}% ===")
    print(f"missing plain unique: {sum(len(v) for v in missing_plain.values())}, missing templates: {sum(len(v) for v in missing_tpl.values())}")
    rows = sorted(((len(v), k) for k, v in missing_plain.items()), reverse=True)
    print("\nmissing plain by file:")
    for n, k in rows[:25]:
        print(f"  {n:4d} {k}")
    rows_t = sorted(((len(v), k) for k, v in missing_tpl.items()), reverse=True)
    print("\nmissing templates by file:")
    for n, k in rows_t[:25]:
        print(f"  {n:4d} {k}")

    # 输出到 JSON 供后续补词
    out = {"missing_plain": {k: sorted(v) for k, v in missing_plain.items()}, "missing_templates": {k: sorted(v) for k, v in missing_tpl.items()}}
    (ROOT / ".i18n_missing.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")

    flat = sorted({s for v in missing_plain.values() for s in v}, key=lambda x: (len(x), x))
    print(f"\n--- first {args.show} missing plain strings ---")
    for s in flat[: args.show]:
        print("  ", repr(s)[:140])


def _full_seg_covered(i18n, s: str) -> bool:
    """粗判：字符串是否能被分段术语完全替换掉中文（仅用于覆盖率估算）。"""

    out = i18n._SEG_PATTERN.sub(lambda m: i18n.SEGMENTS.get(m.group(0), m.group(0)), s)
    return not CJK.search(out)


def _template_coverable(i18n, t: str) -> bool:
    """粗判：模板的中文片段能否通过分段术语全部替换，或模板本身在 TEMPLATES 中（带参数变体）。"""

    from netscope import i18n_en

    if t in i18n_en.TEMPLATES:
        return True
    # 分段替换后不含中文 → 可覆盖
    out = i18n._SEG_PATTERN.sub(lambda m: i18n.SEGMENTS.get(m.group(0), m.group(0)), t) if i18n._SEG_PATTERN else t
    return not CJK.search(out)


if __name__ == "__main__":
    main()
