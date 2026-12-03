"""Tests for canary-pixels pure-Python PNG steganography and CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from canary_pixels.cli import main
from canary_pixels.stego import (
    CanaryError,
    create_sample_png,
    embed_canary_png,
    extract_canary_png,
)


def test_embed_and_extract_canary_with_hmac_verification(tmp_path: Path) -> None:
    src = create_sample_png(tmp_path / "clean.png", width=120, height=90)
    dst = tmp_path / "watermarked.png"

    meta = embed_canary_png(src, dst, recipient_id="recruiter-acme-corp", secret_key="top-secret-key")
    assert meta["recipient_id"] == "recruiter-acme-corp"
    assert dst.exists()

    extracted = extract_canary_png(dst, secret_key="top-secret-key")
    assert extracted == "recruiter-acme-corp"

    with pytest.raises(CanaryError):
        extract_canary_png(dst, secret_key="wrong-key")


def test_cli_roundtrip(tmp_path: Path, capsys) -> None:
    src = tmp_path / "s.png"
    dst = tmp_path / "w.png"
    assert main(["sample", str(src)]) == 0
    assert main(["embed", str(src), str(dst), "--recipient", "investor-42", "--key", "k123"]) == 0
    capsys.readouterr()
    assert main(["extract", str(dst), "--key", "k123"]) == 0
    res = json.loads(capsys.readouterr().out)
    assert res["verified_recipient"] == "investor-42"
