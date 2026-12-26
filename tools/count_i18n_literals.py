"""统计各模块中需要翻译的中文字面量（排除 docstring 与注释），用于规划多语言改造。"""
from __future__ import annotations

import ast
import pathlib
import re

CJK = re.compile(r"[\u4e00-\u9fff]")


def count_file(path: pathlib.Path) -> tuple[int, int]:
    """返回 (普通字符串里的中文节点数, f-string 里的中文节点数)。"""
    src = path.read_text(encoding="utf-8")
    tree = ast.parse(src)
    doc_nodes: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
                doc_nodes.add(id(body[0].value))
    plain = fstr = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in doc_nodes and CJK.search(node.value):
            plain += 1
        elif isinstance(node, ast.JoinedStr) and any(isinstance(v, ast.Constant) and isinstance(v.value, str) and CJK.search(v.value) for v in node.values):
            fstr += 1
    return plain, fstr


def main() -> None:
    rows = []
    ui_plain = ui_f = be_plain = be_f = 0
    for p in sorted(pathlib.Path("netscope").rglob("*.py")):
        try:
            plain, fstr = count_file(p)
        except SyntaxError:
            continue
        if plain or fstr:
            rows.append((plain + fstr, plain, fstr, str(p)))
            if "ui" in p.parts:
                ui_plain += plain
                ui_f += fstr
            else:
                be_plain += plain
                be_f += fstr
    for total, plain, fstr, p in sorted(rows, key=lambda r: -r[0]):
        print(f"{total:4d} (plain {plain:3d} / f-str {fstr:3d})  {p}")
    print(f"\nUI: plain={ui_plain} fstr={ui_f} total={ui_plain+ui_f}")
    print(f"Backend: plain={be_plain} fstr={be_f} total={be_plain+be_f}")
    print(f"ALL: {ui_plain+ui_f+be_plain+be_f}")


if __name__ == "__main__":
    main()
