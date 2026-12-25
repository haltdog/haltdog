"""Request bodies an agent sends compressed. Codex signed in with a ChatGPT plan sends zstd, and a body Haltdog cannot
read is one it cannot check, so gzip, deflate and zstd are undone here and the call goes on uncompressed."""

from __future__ import annotations

import io
import zlib

MAX_BODY = 256 * 1024 * 1024  # a small body can unpack to more than this computer has memory for


class TooLarge(Exception):
    pass


def _inflate(data: bytes, wbits: int, limit: int) -> bytes:
    d = zlib.decompressobj(wbits)
    out = d.decompress(data, limit + 1)
    if not d.eof and len(out) <= limit:
        raise ValueError("the compressed body is cut off")
    return out


def _unzstd(data: bytes, limit: int) -> bytes:
    try:
        from compression import zstd  # Python 3.14 and newer
    except ImportError:
        import zstandard

        with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(data), read_across_frames=True) as r:
            return r.read(limit + 1)
    with zstd.ZstdFile(io.BytesIO(data)) as f:
        return f.read(limit + 1)


def decoded(data: bytes, encoding: str, limit: int = MAX_BODY) -> bytes | None:
    """``data`` with ``encoding`` (a Content-Encoding header) undone; None when it is one Haltdog does not know or the
    data is not in it. Raises TooLarge when it unpacks to more than ``limit`` bytes."""
    for name in reversed([p.strip().lower() for p in encoding.split(",") if p.strip()]):
        try:
            if name in ("gzip", "x-gzip"):
                data = _inflate(data, 31, limit)
            elif name == "deflate":  # zlib's format by the standard; some send it raw
                try:
                    data = _inflate(data, 15, limit)
                except zlib.error:
                    data = _inflate(data, -15, limit)
            elif name == "zstd":
                data = _unzstd(data, limit)
            elif name != "identity":
                return None
        except TooLarge:
            raise
        except Exception:  # noqa: BLE001 - zlib, zstandard and the standard library each raise their own
            return None
        if len(data) > limit:
            raise TooLarge
    return data
