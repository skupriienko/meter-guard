"""Smoke test for fuzz tier."""

from __future__ import annotations


def test_fuzz_smoke() -> None:
    import meter_guard  # noqa: F401

    assert True
