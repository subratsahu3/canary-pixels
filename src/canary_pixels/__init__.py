"""Canary Pixels: pure-Python PNG steganographic leak-tracing watermarker."""

from .stego import (
    CanaryError,
    create_sample_png,
    embed_canary_png,
    extract_canary_png,
)

__all__ = [
    "CanaryError",
    "create_sample_png",
    "embed_canary_png",
    "extract_canary_png",
]
__version__ = "0.1.0"
