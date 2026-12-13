"""Minimal MaxMind DB v2 reader implemented with Python's standard library.

TRACE only needs deterministic read-only lookup of bundled GeoLite2 City,
Country, and ASN databases.  This module deliberately implements that small
reader surface so an offline analysis server does not need ``pip install
maxminddb`` or a C extension.

The implementation follows the public MaxMind DB 2.0 file-format contract:
24/28/32-bit search-tree records, IPv4-in-IPv6 lookup, data-section pointers,
and the scalar/container types used by GeoLite2.  It includes conservative
bounds on nesting, value count, and payload size.
"""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import mmap
from pathlib import Path
import struct
from typing import Any

METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"
_POINTER_OFFSETS = {1: 0, 2: 2048, 3: 526336, 4: 0}


class InvalidDatabaseError(ValueError):
    pass


@dataclass(frozen=True)
class Metadata:
    node_count: int
    record_size: int
    ip_version: int
    database_type: str = ""
    binary_format_major_version: int = 0
    binary_format_minor_version: int = 0
    build_epoch: int = 0
    languages: tuple[str, ...] = ()
    description: dict[str, str] | None = None

    @property
    def node_byte_size(self) -> int:
        return self.record_size * 2 // 8

    @property
    def search_tree_size(self) -> int:
        return self.node_count * self.node_byte_size


class _Budget:
    __slots__ = ("values",)
    def __init__(self) -> None:
        self.values = 0


class _Decoder:
    MAX_DEPTH = 512
    MAX_VALUES = 1_000_000
    MAX_PAYLOAD = 16_843_036

    def __init__(self, buf: mmap.mmap, pointer_base: int):
        self.buf = buf
        self.pointer_base = pointer_base

    def _need(self, off: int, n: int) -> None:
        if off < 0 or n < 0 or off + n > len(self.buf):
            raise InvalidDatabaseError("MMDB field extends beyond file")

    def decode(self, off: int, *, _depth: int = 0, _seen: frozenset[int] = frozenset(), _budget: _Budget | None = None) -> tuple[Any, int]:
        if _depth > self.MAX_DEPTH:
            raise InvalidDatabaseError("MMDB nesting limit exceeded")
        if _budget is None:
            _budget = _Budget()
        _budget.values += 1
        if _budget.values > self.MAX_VALUES:
            raise InvalidDatabaseError("MMDB decoded-value limit exceeded")

        self._need(off, 1)
        ctrl = self.buf[off]
        off += 1
        dtype = ctrl >> 5
        if dtype == 0:
            self._need(off, 1)
            dtype = self.buf[off] + 7
            off += 1

        size_bits = ctrl & 0x1F
        if dtype == 1:  # pointer: 001SSVVV
            pointer_size = ((size_bits >> 3) & 0x03) + 1
            pointer = size_bits & 0x07
            if pointer_size == 4:
                pointer = 0  # VVV bits are ignored for four-byte pointers.
            self._need(off, pointer_size)
            for b in self.buf[off:off + pointer_size]:
                pointer = (pointer << 8) | b
            pointer += _POINTER_OFFSETS[pointer_size]
            return_off = off + pointer_size
            target = self.pointer_base + pointer
            if target in _seen:
                raise InvalidDatabaseError("MMDB pointer cycle")
            value, _ = self.decode(
                target,
                _depth=_depth + 1,
                _seen=_seen | {target},
                _budget=_budget,
            )
            return value, return_off

        size = size_bits
        if size == 29:
            self._need(off, 1)
            size = 29 + self.buf[off]
            off += 1
        elif size == 30:
            self._need(off, 2)
            size = 285 + int.from_bytes(self.buf[off:off + 2], "big")
            off += 2
        elif size == 31:
            self._need(off, 3)
            size = 65_821 + int.from_bytes(self.buf[off:off + 3], "big")
            off += 3
        if size > self.MAX_PAYLOAD:
            raise InvalidDatabaseError("MMDB payload limit exceeded")

        if dtype == 2:  # UTF-8
            self._need(off, size)
            try:
                return bytes(self.buf[off:off + size]).decode("utf-8"), off + size
            except UnicodeDecodeError as exc:
                raise InvalidDatabaseError("invalid MMDB UTF-8") from exc
        if dtype == 3:  # double
            if size != 8:
                raise InvalidDatabaseError("invalid MMDB double size")
            self._need(off, 8)
            return struct.unpack(">d", self.buf[off:off + 8])[0], off + 8
        if dtype == 4:  # bytes
            self._need(off, size)
            return bytes(self.buf[off:off + size]), off + size
        if dtype in {5, 6, 9, 10}:  # unsigned integers
            self._need(off, size)
            return int.from_bytes(self.buf[off:off + size], "big"), off + size
        if dtype == 8:  # signed 32-bit; shorter encodings are positive by spec
            if size > 4:
                raise InvalidDatabaseError("invalid MMDB int32 size")
            self._need(off, size)
            return int.from_bytes(self.buf[off:off + size], "big", signed=(size == 4)), off + size
        if dtype == 7:  # map (size is pair count)
            if size > self.MAX_VALUES:
                raise InvalidDatabaseError("MMDB map too large")
            out: dict[str, Any] = {}
            cur = off
            for _ in range(size):
                key, cur = self.decode(cur, _depth=_depth + 1, _seen=_seen, _budget=_budget)
                if not isinstance(key, str):
                    raise InvalidDatabaseError("MMDB map key is not UTF-8")
                value, cur = self.decode(cur, _depth=_depth + 1, _seen=_seen, _budget=_budget)
                out[key] = value
            return out, cur
        if dtype == 11:  # array
            if size > self.MAX_VALUES:
                raise InvalidDatabaseError("MMDB array too large")
            out = []
            cur = off
            for _ in range(size):
                value, cur = self.decode(cur, _depth=_depth + 1, _seen=_seen, _budget=_budget)
                out.append(value)
            return out, cur
        if dtype in {12, 13}:  # deprecated cache/end markers
            if size != 0:
                raise InvalidDatabaseError("invalid deprecated MMDB marker")
            return None, off
        if dtype == 14:  # boolean; size bits encode the value
            if size not in {0, 1}:
                raise InvalidDatabaseError("invalid MMDB boolean")
            return bool(size), off
        if dtype == 15:  # float
            if size != 4:
                raise InvalidDatabaseError("invalid MMDB float size")
            self._need(off, 4)
            return struct.unpack(">f", self.buf[off:off + 4])[0], off + 4
        raise InvalidDatabaseError(f"unsupported MMDB data type {dtype}")


class Reader:
    """Read-only, mmap-backed MaxMind DB reader."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._fh = self.path.open("rb")
        try:
            self._buf = mmap.mmap(self._fh.fileno(), 0, access=mmap.ACCESS_READ)
            marker = self._buf.rfind(METADATA_MARKER)
            if marker < 0 or len(self._buf) - marker > 128 * 1024:
                raise InvalidDatabaseError("MMDB metadata marker missing or misplaced")
            metadata_start = marker + len(METADATA_MARKER)
            raw, _ = _Decoder(self._buf, metadata_start).decode(metadata_start)
            if not isinstance(raw, dict):
                raise InvalidDatabaseError("MMDB metadata is not a map")
            try:
                node_count = int(raw["node_count"])
                record_size = int(raw["record_size"])
                ip_version = int(raw["ip_version"])
            except (KeyError, TypeError, ValueError) as exc:
                raise InvalidDatabaseError("required MMDB metadata missing") from exc
            if record_size not in {24, 28, 32}:
                raise InvalidDatabaseError(f"unsupported MMDB record size {record_size}")
            if ip_version not in {4, 6} or node_count <= 0:
                raise InvalidDatabaseError("invalid MMDB tree metadata")
            self._metadata = Metadata(
                node_count=node_count,
                record_size=record_size,
                ip_version=ip_version,
                database_type=str(raw.get("database_type", "")),
                binary_format_major_version=int(raw.get("binary_format_major_version", 0) or 0),
                binary_format_minor_version=int(raw.get("binary_format_minor_version", 0) or 0),
                build_epoch=int(raw.get("build_epoch", 0) or 0),
                languages=tuple(str(x) for x in (raw.get("languages") or [])),
                description=dict(raw.get("description") or {}),
            )
            if self._metadata.binary_format_major_version not in {0, 2}:
                raise InvalidDatabaseError("unsupported MMDB major format version")
            tree_end = self._metadata.search_tree_size
            if tree_end + 16 > marker:
                raise InvalidDatabaseError("MMDB search tree overlaps metadata")
            if self._buf[tree_end:tree_end + 16] != b"\x00" * 16:
                raise InvalidDatabaseError("MMDB data-section separator missing")
            self._data_base = tree_end + 16
            self._decoder = _Decoder(self._buf, self._data_base)
            self._ipv4_start_node = self._compute_ipv4_start_node()
        except Exception:
            try:
                self._buf.close()
            except Exception:
                pass
            self._fh.close()
            raise

    def metadata(self) -> Metadata:
        return self._metadata

    def _node_pair(self, node: int) -> tuple[int, int]:
        if node < 0 or node >= self._metadata.node_count:
            raise InvalidDatabaseError("MMDB node out of range")
        off = node * self._metadata.node_byte_size
        rs = self._metadata.record_size
        b = self._buf[off:off + self._metadata.node_byte_size]
        if rs == 24:
            return int.from_bytes(b[:3], "big"), int.from_bytes(b[3:6], "big")
        if rs == 28:
            # The high four bits of each 28-bit pointer share byte 3.
            left = ((b[3] & 0xF0) << 20) | int.from_bytes(b[:3], "big")
            right = ((b[3] & 0x0F) << 24) | int.from_bytes(b[4:7], "big")
            return left, right
        return int.from_bytes(b[:4], "big"), int.from_bytes(b[4:8], "big")

    def _compute_ipv4_start_node(self) -> int:
        if self._metadata.ip_version == 4:
            return 0
        node = 0
        # IPv4 lives in the least-significant 32 bits of ::/96.
        for _ in range(96):
            if node >= self._metadata.node_count:
                return node
            node = self._node_pair(node)[0]
        return node

    def get(self, ip: str | ipaddress._BaseAddress) -> Any | None:
        address = ipaddress.ip_address(ip)
        if self._metadata.ip_version == 4 and address.version == 6:
            raise ValueError("IPv6 address cannot be looked up in IPv4 MMDB")
        if address.version == 4 and self._metadata.ip_version == 6:
            node = self._ipv4_start_node
            depth = 32
        else:
            node = 0
            depth = address.max_prefixlen
        value = int(address)
        for bit_index in range(depth):
            if node >= self._metadata.node_count:
                break
            bit = (value >> (depth - bit_index - 1)) & 1
            node = self._node_pair(node)[bit]
        if node == self._metadata.node_count:
            return None
        if node < self._metadata.node_count:
            return None
        # Tree data pointers simplify to search_tree_size + (record-node_count).
        file_offset = self._metadata.search_tree_size + (node - self._metadata.node_count)
        result, _ = self._decoder.decode(file_offset)
        return result

    def close(self) -> None:
        try:
            self._buf.close()
        finally:
            self._fh.close()

    def __enter__(self) -> "Reader":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


def open_database(path: str | Path) -> Reader:
    return Reader(path)
