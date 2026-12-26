"""模拟新电脑首次运行：在空的临时目录验证随包模板压缩包可自动解压出完整官方模板库，测完移入回收站。"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import netscope.vuln_scan as vs

tmp_base = Path(tempfile.mkdtemp(prefix="ns_tpl_autounpack_test_"))
try:
    vs.APP_DATA_DIR = tmp_base  # 指向全新的空数据目录，模拟未解压模板的电脑
    tdir, count = vs.ensure_nuclei_templates()
    print(f"自动解压结果：目录={tdir}，yaml 模板数={count}")
    ok = count >= 14000 and Path(tdir).is_dir()
    print("TEMPLATE AUTO-UNPACK:", "PASS" if ok else "FAIL")
finally:
    subprocess.run(
        [sys.executable, r"C:\Users\User\.workbuddy\scripts\trash.py", str(tmp_base)],
        env={**os.environ, "PYTHONIOENCODING": "utf-8"}, timeout=120, check=False,
    )
