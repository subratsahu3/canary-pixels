"""Pure-Python 24-bit RGB/RGBA PNG codec and keyed LSB canary watermarking."""

from __future__ import annotations

import hashlib
import hmac
import struct
import zlib
from pathlib import Path

_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_MAGIC = b"CNRY"


class CanaryError(ValueError):
    """Raised when PNG decoding or canary verification fails."""


def _chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack("!I", len(data)) + tag + data + struct.pack("!I", crc)


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def read_png_pixels(path: str | Path) -> tuple[int, int, int, bytearray]:
    """Decode an 8-bit RGB (color_type=2) or RGBA (color_type=6) PNG into raw channel bytes."""
    raw = Path(path).read_bytes()
    if not raw.startswith(_PNG_SIG):
        raise CanaryError("Not a valid PNG file")

    pos = len(_PNG_SIG)
    width = height = bit_depth = color_type = 0
    idat_parts: list[bytes] = []

    while pos + 8 <= len(raw):
        length, ctype = struct.unpack("!I4s", raw[pos : pos + 8])
        pos += 8
        cdata = raw[pos : pos + length]
        pos += length + 4  # skip data + CRC
        if ctype == b"IHDR":
            width, height, bit_depth, color_type, _, _, interlace = struct.unpack("!IIBBBBB", cdata)
            if bit_depth != 8 or color_type not in (2, 6) or interlace != 0:
                raise CanaryError("Only non-interlaced 8-bit RGB/RGBA PNG images are supported")
        elif ctype == b"IDAT":
            idat_parts.append(cdata)
        elif ctype == b"IEND":
            break

    if width <= 0 or height <= 0 or not idat_parts:
        raise CanaryError("Incomplete PNG data")

    bpp = 3 if color_type == 2 else 4
    stride = width * bpp
    decompressed = zlib.decompress(b"".join(idat_parts))
    if len(decompressed) != height * (stride + 1):
        raise CanaryError("Unexpected decompressed PNG scanline size")

    pixels = bytearray(height * stride)
    prev_row = bytearray(stride)
    in_idx = 0
    for y in range(height):
        flt = decompressed[in_idx]
        in_idx += 1
        row = bytearray(decompressed[in_idx : in_idx + stride])
        in_idx += stride
        if flt == 1:
            for i in range(bpp, stride):
                row[i] = (row[i] + row[i - bpp]) & 0xFF
        elif flt == 2:
            for i in range(stride):
                row[i] = (row[i] + prev_row[i]) & 0xFF
        elif flt == 3:
            for i in range(stride):
                left = row[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + ((left + prev_row[i]) >> 1)) & 0xFF
        elif flt == 4:
            for i in range(stride):
                left = row[i - bpp] if i >= bpp else 0
                up = prev_row[i]
                up_left = prev_row[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + _paeth(left, up, up_left)) & 0xFF
        elif flt != 0:
            raise CanaryError(f"Unsupported PNG filter type: {flt}")
        pixels[y * stride : (y + 1) * stride] = row
        prev_row = row

    return width, height, bpp, pixels


def write_png_pixels(path: str | Path, width: int, height: int, bpp: int, pixels: bytes | bytearray) -> None:
    """Encode raw 8-bit RGB/RGBA pixels as a lossless PNG."""
    color_type = 2 if bpp == 3 else 6
    stride = width * bpp
    raw_lines = bytearray()
    for y in range(height):
        raw_lines.append(0)  # filter 0
        raw_lines.extend(pixels[y * stride : (y + 1) * stride])

    ihdr = struct.pack("!IIBBBBB", width, height, 8, color_type, 0, 0, 0)
    png_bytes = _PNG_SIG + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(bytes(raw_lines), level=6)) + _chunk(b"IEND", b"")
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(png_bytes)


def create_sample_png(path: str | Path, width: int = 160, height: int = 120) -> Path:
    """Generate a gradient sample RGB PNG image."""
    pixels = bytearray(width * height * 3)
    for y in range(height):
        for x in range(width):
            idx = (y * width + x) * 3
            pixels[idx] = (x * 255) // max(1, width - 1)
            pixels[idx + 1] = (y * 255) // max(1, height - 1)
            pixels[idx + 2] = ((x ^ y) * 3) & 0xFF
    write_png_pixels(path, width, height, 3, pixels)
    return Path(path)


def _keyed_positions(total_slots: int, needed_bits: int, secret_key: str) -> list[int]:
    if needed_bits > total_slots:
        raise CanaryError(f"Image too small ({total_slots} channels) for {needed_bits}-bit canary")
    used: set[int] = set()
    positions: list[int] = []
    counter = 0
    key_bytes = secret_key.encode("utf-8")
    while len(positions) < needed_bits:
        digest = hashlib.sha256(key_bytes + counter.to_bytes(4, "big")).digest()
        counter += 1
        for off in range(0, 32, 4):
            val = int.from_bytes(digest[off : off + 4], "big") % total_slots
            if val not in used:
                used.add(val)
                positions.append(val)
                if len(positions) == needed_bits:
                    break
    return positions


def embed_canary_png(
    src_png: str | Path,
    dst_png: str | Path,
    recipient_id: str,
    secret_key: str,
) -> dict:
    """Embed an HMAC-authenticated invisible LSB canary for recipient_id into src_png."""
    if not recipient_id.strip():
        raise CanaryError("recipient_id must not be empty")
    width, height, bpp, pixels = read_png_pixels(src_png)

    rec_bytes = recipient_id.strip().encode("utf-8")
    if len(rec_bytes) > 255:
        raise CanaryError("recipient_id exceeds 255 bytes")
    tag8 = hmac.new(secret_key.encode("utf-8"), rec_bytes, hashlib.sha256).digest()[:8]
    payload = _MAGIC + bytes([len(rec_bytes)]) + rec_bytes + tag8
    bits = [(byte >> shift) & 1 for byte in payload for shift in range(7, -1, -1)]

    # Use RGB channels (skip alpha channel if RGBA)
    rgb_slots = [i for i in range(len(pixels)) if (bpp == 3 or (i % 4) != 3)]
    chosen = _keyed_positions(len(rgb_slots), len(bits), secret_key)

    for bit, slot_idx in zip(bits, chosen):
        px_idx = rgb_slots[slot_idx]
        pixels[px_idx] = (pixels[px_idx] & 0xFE) | bit

    write_png_pixels(dst_png, width, height, bpp, pixels)
    return {"output": str(dst_png), "recipient_id": recipient_id.strip(), "bits_embedded": len(bits), "hmac_prefix": tag8.hex()}


def extract_canary_png(png_path: str | Path, secret_key: str) -> str:
    """Extract and cryptographically verify the embedded recipient_id from a PNG."""
    _, _, bpp, pixels = read_png_pixels(png_path)
    rgb_slots = [i for i in range(len(pixels)) if (bpp == 3 or (i % 4) != 3)]

    header_bits = 5 * 8  # 4-byte magic + 1-byte length
    pos_hdr = _keyed_positions(len(rgb_slots), header_bits, secret_key)
    hdr_bytes = bytearray()
    for b_idx in range(5):
        val = 0
        for bit_i in range(8):
            slot = pos_hdr[b_idx * 8 + bit_i]
            val = (val << 1) | (pixels[rgb_slots[slot]] & 1)
        hdr_bytes.append(val)

    if bytes(hdr_bytes[:4]) != _MAGIC:
        raise CanaryError("No valid canary signature found (wrong key or unwatermarked image)")
    rec_len = hdr_bytes[4]
    total_bytes = 5 + rec_len + 8
    pos_all = _keyed_positions(len(rgb_slots), total_bytes * 8, secret_key)

    full = bytearray()
    for b_idx in range(total_bytes):
        val = 0
        for bit_i in range(8):
            slot = pos_all[b_idx * 8 + bit_i]
            val = (val << 1) | (pixels[rgb_slots[slot]] & 1)
        full.append(val)

    rec_bytes = bytes(full[5 : 5 + rec_len])
    tag8 = bytes(full[5 + rec_len :])
    expected_tag = hmac.new(secret_key.encode("utf-8"), rec_bytes, hashlib.sha256).digest()[:8]
    if not hmac.compare_digest(tag8, expected_tag):
        raise CanaryError("Canary HMAC verification failed")
    return rec_bytes.decode("utf-8")
