"""测试夹具：合成 AI 环境（fixture HOME）+ 导出辅助函数。

所有测试都在临时目录里进行，绝不触碰真实 HOME。
"""
from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "src", ROOT / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from make_fixture_home import DOC_EXAMPLE, build_fixture  # noqa: E402

from ai_porter.core.exporter import export  # noqa: E402
from ai_porter.core.paths import build_context  # noqa: E402
from ai_porter.core.registry import Registry  # noqa: E402
from ai_porter.core.scanner import scan  # noqa: E402

# runtime 类适配器会调用真实系统命令（brew/npm/uv…），测试里排除以保证隔离与速度
CATEGORIES = ["agent", "mcp", "gateway"]


@dataclass
class Lab:
    root: Path
    home: Path
    planted: dict[str, str]
    doc_example: str


@pytest.fixture(scope="session")
def lab(tmp_path_factory) -> Lab:
    root = tmp_path_factory.mktemp("aip-lab")
    home = root / "home"
    planted = build_fixture(home)
    return Lab(root=root, home=home, planted=planted, doc_example=DOC_EXAMPLE)


@pytest.fixture
def run_export(lab, tmp_path):
    def _run(mode: str = "redact", password: str | None = None):
        ctx = build_context(home=lab.home)
        registry = Registry.load(user_dir=lab.home / ".ai-porter" / "adapters")
        result = scan(registry.select(CATEGORIES, None), ctx)
        out = tmp_path / f"{mode}.aip"
        manifest = export(result, ctx, out, mode, password)
        return out, manifest

    return _run


def snapshot(root: Path) -> dict[str, tuple[int, int, str]]:
    """目录快照：相对路径 → (大小, mtime_ns, sha256)，用于验证只读。"""
    out: dict[str, tuple[int, int, str]] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            st = p.stat()
            out[p.relative_to(root).as_posix()] = (
                st.st_size, st.st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest())
    return out
