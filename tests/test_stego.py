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


def test_rgba_preserves_alpha_and_boundary_errors(tmp_path: Path) -> None:
    from canary_pixels.stego import read_png_pixels, write_png_pixels

    w, h = 64, 48
    rgba = bytearray([100, 150, 200, 128] * (w * h))
    src_rgba = tmp_path / "alpha.png"
    dst_rgba = tmp_path / "alpha_marked.png"
    write_png_pixels(src_rgba, w, h, 4, rgba)

    embed_canary_png(src_rgba, dst_rgba, recipient_id="partner-alpha", secret_key="sec-alpha")
    assert extract_canary_png(dst_rgba, secret_key="sec-alpha") == "partner-alpha"

    _, _, bpp, out_px = read_png_pixels(dst_rgba)
    assert bpp == 4
    assert all(out_px[i] == 128 for i in range(3, len(out_px), 4))

    # Reject unwatermarked image and blank recipient
    with pytest.raises(CanaryError):
        extract_canary_png(src_rgba, secret_key="sec-alpha")
    with pytest.raises(CanaryError):
        embed_canary_png(src_rgba, dst_rgba, recipient_id="   ", secret_key="sec-alpha")
