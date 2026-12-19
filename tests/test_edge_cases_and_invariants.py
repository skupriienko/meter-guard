"""Repository hygiene, licensing, and English-Only / Zero-Leakage invariant tests."""

from __future__ import annotations

import re
from pathlib import Path

from meter_guard.quantizer import quantize_dahlia_decimal

REPO_ROOT = Path(__file__).resolve().parent.parent
CYRILLIC_RE = re.compile(r"[\u0400-\u04FF]")
FORBIDDEN_INTERNAL_TOKENS = (
    "domain:business",
    "TOK" + "QOR",
    "tok" + "qor",
    "Portfolio Rank",
    "Prototype #",
    "MCDA",
    "Swarm Run",
    "Trojan-Horse",
    "Founder Stack",
    "BWI",
    "Ideality",
    "Code Nodes",
)


def _iter_repo_text_files() -> list[Path]:
    files: list[Path] = []
    skip_dirs = {".git", ".pytest_cache", ".mypy_cache", ".ruff_cache", "target", "__pycache__"}
    for path in REPO_ROOT.rglob("*"):
        if any(part in skip_dirs or part.endswith(".egg-info") for part in path.parts):
            continue
        if path.name.startswith("."):
            continue
        if path.is_file() and path.suffix in {
            ".py",
            ".rs",
            ".toml",
            ".md",
            ".yaml",
            ".yml",
            ".json",
            ".txt",
            ".ts",
            ".go",
            "",
        }:
            files.append(path)
    return files


def test_repository_is_strictly_english_only_with_zero_internal_leakage() -> None:
    self_path = Path(__file__).resolve()
    for file_path in _iter_repo_text_files():
        content = file_path.read_text(encoding="utf-8")
        assert not CYRILLIC_RE.search(content), f"Cyrillic text found in {file_path}"
        if file_path.resolve() == self_path:
            continue
        for token in FORBIDDEN_INTERNAL_TOKENS:
            assert token not in content, f"Forbidden internal token {token!r} found in {file_path}"


def test_packaging_and_dual_contour_license_files_present() -> None:
    assert (REPO_ROOT / "src" / "meter_guard" / "py.typed").is_file()
    license_text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in license_text
    assert "Version 2.0" in license_text

    commercial_text = (REPO_ROOT / "LICENSE-COMMERCIAL.md").read_text(encoding="utf-8")
    assert "Common Paper Software License Agreement" in commercial_text
    assert "200" in commercial_text
    assert "$199.00" in commercial_text
    assert '"AS IS"' in commercial_text


def test_quantizer_handles_boundary_integers_and_subnormal_zeros() -> None:
    assert quantize_dahlia_decimal("0.00000000000000000000") == "0"
    assert quantize_dahlia_decimal("999999999999999") == "999999999999999"
    assert quantize_dahlia_decimal("1000000000000005") == "1000000000000010"
