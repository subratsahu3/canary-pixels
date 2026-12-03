# Canary Pixels

**Live Interactive Website (24/7):** [https://subratsahu3.github.io/canary-pixels/](https://subratsahu3.github.io/canary-pixels/)

Zero-dependency pure-Python PNG steganographic leak-tracing watermarker with HMAC-SHA256 verification.

## Features
- **Pure-Python Lossless PNG Codec:** Decodes/encodes 8-bit RGB/RGBA PNGs (filter modes 0–4) using only Python's standard library (`zlib`, `struct`, `hmac`).
- **Keyed Pseudo-Random Pixel Scattering:** Spreads payload bits across image channels using a SHA-256 keystream so leaks cannot be spotted visually or by reading sequential header pixels.
- **HMAC-SHA256 Authentication:** Verifies extracted recipient IDs cryptographically before attributing a leak.
- **Interactive Browser Studio:** Upload or generate screenshots, embed invisible recipient watermarks via `<canvas>` + Web Crypto, download lossless PNGs, and extract leakers client-side.

## Quick Start

```bash
pip install -e .
canary-pixels sample clean.png
canary-pixels embed clean.png shared_acme.png --recipient "acme-corp" --key "my-secret"
canary-pixels extract shared_acme.png --key "my-secret"
```

## Run Tests

```bash
python -m pytest -v
```

## Author
Subrat Sahu ([@subratsahu3](https://github.com/subratsahu3)) — `subratsahu195@gmail.com`
