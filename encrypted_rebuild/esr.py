#!/usr/bin/env python3
"""Encrypted storage expansion rebuild reference engine.

The module implements the five recovery requirements as executable code:

* every logical block is an AES-256-GCM frame with a fresh nonce and AAD
  binding volume, block id, key version, flags and length;
* rebuild uses explicit frame headers rather than assuming old/new stride;
* a durable bitmap checkpoint enables resume after a graceful stop or SIGKILL;
* chunk workers write disjoint slots and checkpoint updates are serialized;
* an flock prevents two rebuild processes from owning the same destination.

The local ``key.bin`` file is a test stand-in for a KMS/HSM key handle.  The
library API accepts key bytes directly, so production callers can supply keys
from a real key-management service.
"""
from __future__ import annotations

import argparse
import base64
import fcntl
import json
import os
import signal
import struct
import sys
import statistics
import tempfile
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

META_FILE = "meta.json"
DATA_FILE = "data.bin"
KEY_FILE = "key.bin"
CHECKPOINT_FILE = "checkpoint.json"
LOCK_FILE = "rebuild.lock"

MAGIC_VOLUME = b"ESRVOL1\x00"
MAGIC_FRAME = b"ESRFRM1\x00"
MAGIC_PLAINTEXT = b"ESRPLN1\x00"
AAD_MAGIC = b"ESRAAD1\x00"

KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
VOLUME_ID_SIZE = 16
HEADER_SIZE = 64
DEFAULT_PAYLOAD_SIZE = 4096
MIN_PAYLOAD_SIZE = 16
MAX_PAYLOAD_SIZE = 1024 * 1024
MAX_WORKERS = 16
DEFAULT_CHECKPOINT_EVERY = 64

HEADER_STRUCT = struct.Struct("<8sIIQIIIIII12s4s")
AAD_STRUCT = struct.Struct("<8s16sQIII")

MODE_PRESERVE = "preserve"
MODE_REENCRYPT = "reencrypt"
FAULT_KILL_AFTER_WRITE = "kill_after_write"


class ESRError(Exception):
    """Base class for expected ESR failures."""


class ESRFormatError(ESRError):
    pass


class ESRCrcError(ESRError):
    pass


class ESRAuthenticationError(ESRError):
    pass


class ESRIoError(ESRError):
    pass


class ESRLockedError(ESRError):
    pass


class ESRCheckpointError(ESRError):
    pass


class ESRVerificationError(ESRError):
    def __init__(self, report: "VerifyReport"):
        self.report = report
        super().__init__(
            f"verification failed: {report.failed_blocks} bad block(s) "
            f"of {report.checked_blocks}"
        )


@dataclass
class VerifyReport:
    checked_blocks: int = 0
    failed_blocks: int = 0


@dataclass
class InitSourceOptions:
    directory: str | Path
    key: bytes | None = None
    key_id: int = 1
    block_count: int = 1024
    payload_size: int = DEFAULT_PAYLOAD_SIZE
    seed: int = 1
    force: bool = False


@dataclass
class RebuildOptions:
    source_directory: str | Path
    destination_directory: str | Path
    source_key: bytes | None = None
    destination_key: bytes | None = None
    destination_key_id: int = 0
    worker_count: int = 0
    checkpoint_every: int = DEFAULT_CHECKPOINT_EVERY
    mode: str = MODE_PRESERVE
    force: bool = False
    max_blocks: int = 0
    fault_at_block: int | None = None
    fault_kind: str | None = None
    progress: Callable[[int], None] | None = None


@dataclass
class RebuildResult:
    total_blocks: int
    processed_blocks: int = 0
    skipped_blocks: int = 0
    checkpoint_blocks: int = 0
    elapsed_seconds: float = 0.0
    throughput_mib_per_second: float = 0.0
    resumed: bool = False
    interrupted: bool = False


def frame_size(payload_size: int) -> int:
    if not MIN_PAYLOAD_SIZE <= payload_size <= MAX_PAYLOAD_SIZE:
        raise ESRFormatError("invalid payload size")
    return HEADER_SIZE + payload_size + TAG_SIZE


def expanded_slot_size(payload_size: int) -> int:
    size = frame_size(payload_size)
    return (size + 4095) & ~4095


def parse_hex_key(text: str) -> bytes:
    try:
        key = bytes.fromhex(text)
    except ValueError as exc:
        raise ESRError("key must be 64 hex characters") from exc
    if len(key) != KEY_SIZE:
        raise ESRError("key must be 32 bytes (64 hex characters)")
    return key


def fsync_directory(directory: str | Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    fd = os.open(os.fspath(directory), flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write_bytes(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            count = os.write(fd, view[written:])
            if count <= 0:
                raise ESRIoError(f"short write to {temporary}")
            written += count
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(temporary, mode)
    os.replace(temporary, path)
    fsync_directory(path.parent)


def write_key(directory: str | Path, key: bytes) -> None:
    if len(key) != KEY_SIZE:
        raise ESRError("invalid key length")
    atomic_write_bytes(Path(directory) / KEY_FILE, key, 0o600)


def read_key(directory: str | Path) -> bytes:
    path = Path(directory) / KEY_FILE
    try:
        key = path.read_bytes()
    except OSError as exc:
        raise ESRIoError(f"cannot read key {path}: {exc}") from exc
    if len(key) != KEY_SIZE:
        raise ESRFormatError("key.bin has an invalid length")
    return key


def write_meta(directory: str | Path, meta: dict[str, Any]) -> None:
    atomic_write_bytes(
        Path(directory) / META_FILE,
        (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        0o644,
    )


def read_meta(directory: str | Path) -> dict[str, Any]:
    path = Path(directory) / META_FILE
    try:
        meta = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ESRFormatError(f"cannot read volume metadata {path}: {exc}") from exc
    required = {
        "magic", "version", "volume_id", "block_count", "payload_size",
        "slot_size", "frame_size", "key_id", "seed", "layout_generation",
        "state",
    }
    if not required.issubset(meta):
        raise ESRFormatError("volume metadata is missing fields")
    if meta["magic"] != MAGIC_VOLUME.decode("ascii").rstrip("\x00"):
        raise ESRFormatError("bad volume magic")
    if meta["frame_size"] != frame_size(meta["payload_size"]):
        raise ESRFormatError("metadata frame size mismatch")
    if meta["slot_size"] < meta["frame_size"]:
        raise ESRFormatError("metadata slot is smaller than a frame")
    return meta


def splitmix64(value: int) -> int:
    value = (value + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return value ^ (value >> 31)


def make_plaintext(payload_size: int, seed: int, block_id: int) -> bytes:
    if payload_size < MIN_PAYLOAD_SIZE:
        raise ESRFormatError("payload is too small for the plaintext marker")
    plaintext = bytearray(payload_size)
    plaintext[: len(MAGIC_PLAINTEXT)] = MAGIC_PLAINTEXT
    struct.pack_into("<Q", plaintext, 8, block_id)
    state = splitmix64(seed ^ (block_id * 0x9E3779B97F4A7C15))
    offset = 16
    while offset < payload_size:
        state = splitmix64(state)
        chunk = struct.pack("<Q", state)
        count = min(len(chunk), payload_size - offset)
        plaintext[offset : offset + count] = chunk[:count]
        offset += count
    return bytes(plaintext)


def validate_plaintext(plaintext: bytes, block_id: int) -> bool:
    return (
        len(plaintext) >= 16
        and plaintext[: len(MAGIC_PLAINTEXT)] == MAGIC_PLAINTEXT
        and struct.unpack_from("<Q", plaintext, 8)[0] == block_id
    )


def build_aad(volume_id: bytes, block_id: int, key_id: int,
              flags: int, plaintext_length: int) -> bytes:
    if len(volume_id) != VOLUME_ID_SIZE:
        raise ESRFormatError("invalid volume id")
    return AAD_STRUCT.pack(
        AAD_MAGIC, volume_id, block_id, key_id, flags, plaintext_length
    )


def pack_header(block_id: int, key_id: int, flags: int,
                plaintext_length: int, nonce: bytes) -> bytearray:
    header = bytearray(
        HEADER_STRUCT.pack(
            MAGIC_FRAME,
            1,
            HEADER_SIZE,
            block_id,
            flags,
            key_id,
            plaintext_length,
            NONCE_SIZE,
            plaintext_length + TAG_SIZE,
            0,
            nonce,
            b"\x00" * 4,
        )
    )
    crc = zlib.crc32(memoryview(header)) & 0xFFFFFFFF
    struct.pack_into("<I", header, 44, crc)
    return header


def parse_header(header: bytes) -> dict[str, Any]:
    try:
        (
            magic, version, header_length, block_id, flags, key_id,
            plaintext_length, nonce_length, ciphertext_length, stored_crc,
            nonce, _reserved,
        ) = HEADER_STRUCT.unpack(header)
    except struct.error as exc:
        raise ESRFormatError("truncated or malformed frame header") from exc

    checked = bytearray(header)
    struct.pack_into("<I", checked, 44, 0)
    actual_crc = zlib.crc32(memoryview(checked)) & 0xFFFFFFFF
    if stored_crc != actual_crc:
        raise ESRCrcError("frame header CRC mismatch")
    if magic != MAGIC_FRAME or version != 1 or header_length != HEADER_SIZE:
        raise ESRFormatError("bad frame magic/version/header length")
    if (
        plaintext_length == 0
        or plaintext_length > MAX_PAYLOAD_SIZE
        or nonce_length != NONCE_SIZE
        or ciphertext_length != plaintext_length + TAG_SIZE
    ):
        raise ESRFormatError("frame length fields are inconsistent")
    return {
        "block_id": block_id,
        "flags": flags,
        "key_id": key_id,
        "plaintext_length": plaintext_length,
        "ciphertext_length": ciphertext_length,
        "nonce": nonce,
    }


def seal_frame(key: bytes, meta: dict[str, Any], block_id: int,
               flags: int, plaintext: bytes) -> bytes:
    nonce = os.urandom(NONCE_SIZE)
    header = pack_header(
        block_id, meta["key_id"], flags, len(plaintext), nonce
    )
    aad = build_aad(
        bytes.fromhex(meta["volume_id"]),
        block_id,
        meta["key_id"],
        flags,
        len(plaintext),
    )
    try:
        sealed = AESGCM(key).encrypt(nonce, plaintext, aad)
    except Exception as exc:
        raise ESRAuthenticationError(f"frame sealing failed: {exc}") from exc
    return bytes(header) + sealed


def open_frame(key: bytes, meta: dict[str, Any], expected_block_id: int,
               frame: bytes) -> tuple[bytes, dict[str, Any]]:
    if len(frame) < HEADER_SIZE:
        raise ESRFormatError("frame is shorter than its header")
    fields = parse_header(frame[:HEADER_SIZE])
    if (
        fields["block_id"] != expected_block_id
        or fields["key_id"] != meta["key_id"]
        or len(frame) != HEADER_SIZE + fields["ciphertext_length"]
    ):
        raise ESRFormatError("frame identity/length does not match slot")
    aad = build_aad(
        bytes.fromhex(meta["volume_id"]),
        fields["block_id"],
        fields["key_id"],
        fields["flags"],
        fields["plaintext_length"],
    )
    try:
        plaintext = AESGCM(key).decrypt(
            fields["nonce"], frame[HEADER_SIZE:], aad
        )
    except InvalidTag as exc:
        raise ESRAuthenticationError(
            f"GCM authentication failed for block {expected_block_id}"
        ) from exc
    except Exception as exc:
        raise ESRAuthenticationError(f"frame opening failed: {exc}") from exc
    return plaintext, fields


def write_all_at(fd: int, offset: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(data):
        count = os.pwrite(fd, view[written:], offset + written)
        if count <= 0:
            raise ESRIoError("short pwrite")
        written += count


def read_all_at(fd: int, offset: int, size: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while total < size:
        chunk = os.pread(fd, size - total, offset + total)
        if not chunk:
            raise ESRIoError(f"short read at offset {offset + total}")
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def read_frame_at(fd: int, meta: dict[str, Any],
                   block_id: int) -> tuple[bytes, dict[str, Any]]:
    offset = block_id * meta["slot_size"]
    header = read_all_at(fd, offset, HEADER_SIZE)
    fields = parse_header(header)
    total_length = HEADER_SIZE + fields["ciphertext_length"]
    if total_length > meta["slot_size"]:
        raise ESRRangeError("frame does not fit its physical slot")
    body = read_all_at(fd, offset + HEADER_SIZE, fields["ciphertext_length"])
    return header + body, fields


class ESRRangeError(ESRError):
    pass


def read_block_plaintext(fd: int, meta: dict[str, Any], key: bytes,
                         block_id: int) -> bytes:
    frame, _fields = read_frame_at(fd, meta, block_id)
    plaintext, _fields = open_frame(key, meta, block_id, frame)
    if not validate_plaintext(plaintext, block_id):
        raise ESRFormatError(f"plaintext marker mismatch for block {block_id}")
    return plaintext


def checkpoint_bitmap_bytes(block_count: int) -> int:
    return (block_count + 7) // 8


def bitmap_get(bitmap: bytearray, block_id: int) -> bool:
    return bool(bitmap[block_id >> 3] & (1 << (block_id & 7)))


def bitmap_set(bitmap: bytearray, block_id: int) -> None:
    bitmap[block_id >> 3] |= 1 << (block_id & 7)


def bitmap_popcount(bitmap: bytearray) -> int:
    return sum(bin(byte).count("1") for byte in bitmap)


def save_checkpoint(directory: str | Path, meta: dict[str, Any],
                    bitmap: bytearray, complete: bool, mode: str,
                    chunk_size: int) -> None:
    payload = {
        "version": 1,
        "volume_id": meta["volume_id"],
        "block_count": meta["block_count"],
        "bitmap_b64": base64.b64encode(bytes(bitmap)).decode("ascii"),
        "complete": complete,
        "mode": mode,
        "chunk_size": chunk_size,
    }
    atomic_write_bytes(
        Path(directory) / CHECKPOINT_FILE,
        (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8"),
        0o600,
    )


def load_checkpoint(directory: str | Path,
                    meta: dict[str, Any]) -> tuple[bytearray, bool]:
    path = Path(directory) / CHECKPOINT_FILE
    expected_size = checkpoint_bitmap_bytes(meta["block_count"])
    if not path.exists():
        return bytearray(expected_size), False
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        bitmap = bytearray(base64.b64decode(payload["bitmap_b64"]))
    except (OSError, json.JSONDecodeError, ValueError, KeyError) as exc:
        raise ESRCheckpointError(f"invalid checkpoint: {exc}") from exc
    if (
        payload.get("version") != 1
        or payload.get("volume_id") != meta["volume_id"]
        or payload.get("block_count") != meta["block_count"]
        or len(bitmap) != expected_size
    ):
        raise ESRCheckpointError("checkpoint does not match the volume")
    return bitmap, bool(payload.get("complete"))


def init_source(options: InitSourceOptions) -> tuple[dict[str, Any], bytes]:
    directory = Path(options.directory)
    directory.mkdir(parents=True, exist_ok=True)
    if options.block_count <= 0:
        raise ESRError("block_count must be positive")
    if not MIN_PAYLOAD_SIZE <= options.payload_size <= MAX_PAYLOAD_SIZE:
        raise ESRError("payload_size is out of range")
    if options.force:
        for name in (META_FILE, DATA_FILE, KEY_FILE, CHECKPOINT_FILE):
            try:
                (directory / name).unlink()
            except FileNotFoundError:
                pass

    key = options.key or os.urandom(KEY_SIZE)
    if len(key) != KEY_SIZE:
        raise ESRError("source key must be 32 bytes")
    write_key(directory, key)

    payload_size = options.payload_size
    meta: dict[str, Any] = {
        "magic": MAGIC_VOLUME.decode("ascii").rstrip("\x00"),
        "version": 1,
        "volume_id": os.urandom(VOLUME_ID_SIZE).hex(),
        "block_count": options.block_count,
        "payload_size": payload_size,
        "frame_size": frame_size(payload_size),
        "slot_size": frame_size(payload_size),
        "key_id": options.key_id,
        "seed": options.seed & 0xFFFFFFFFFFFFFFFF,
        "layout_generation": 1,
        "state": "building",
    }
    write_meta(directory, meta)

    data_path = directory / DATA_FILE
    fd = os.open(data_path, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        for block_id in range(meta["block_count"]):
            plaintext = make_plaintext(
                payload_size, meta["seed"], block_id
            )
            frame = seal_frame(key, meta, block_id, 0, plaintext)
            write_all_at(
                fd, block_id * meta["slot_size"], frame
            )
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        raise
    else:
        os.close(fd)
    fsync_directory(directory)

    meta["state"] = "ready"
    write_meta(directory, meta)
    return meta, key


def verify_volume(directory: str | Path,
                  key: bytes | None = None) -> VerifyReport:
    meta = read_meta(directory)
    active_key = key or read_key(directory)
    fd = os.open(Path(directory) / DATA_FILE, os.O_RDONLY)
    report = VerifyReport()
    try:
        for block_id in range(meta["block_count"]):
            report.checked_blocks += 1
            try:
                read_block_plaintext(fd, meta, active_key, block_id)
            except ESRError:
                report.failed_blocks += 1
            except (OSError, InvalidTag):
                report.failed_blocks += 1
    finally:
        os.close(fd)
    if report.failed_blocks:
        raise ESRVerificationError(report)
    return report


def compare_volumes(source_directory: str | Path,
                   source_key: bytes | None,
                   destination_directory: str | Path,
                   destination_key: bytes | None) -> VerifyReport:
    source_meta = read_meta(source_directory)
    destination_meta = read_meta(destination_directory)
    if (
        source_meta["block_count"] != destination_meta["block_count"]
        or source_meta["payload_size"] != destination_meta["payload_size"]
        or source_meta["volume_id"] != destination_meta["volume_id"]
    ):
        raise ESRFormatError("source and destination volumes are incompatible")
    active_source_key = source_key or read_key(source_directory)
    active_destination_key = destination_key or read_key(destination_directory)
    source_fd = os.open(Path(source_directory) / DATA_FILE, os.O_RDONLY)
    destination_fd = os.open(
        Path(destination_directory) / DATA_FILE, os.O_RDONLY
    )
    report = VerifyReport()
    try:
        for block_id in range(source_meta["block_count"]):
            report.checked_blocks += 1
            source_plain = read_block_plaintext(
                source_fd, source_meta, active_source_key, block_id
            )
            destination_plain = read_block_plaintext(
                destination_fd, destination_meta, active_destination_key,
                block_id,
            )
            if source_plain != destination_plain:
                report.failed_blocks += 1
                raise ESRAuthenticationError(
                    f"plaintext mismatch at block {block_id}"
                )
    finally:
        os.close(source_fd)
        os.close(destination_fd)
    return report


class _DestinationLock:
    def __init__(self, directory: Path):
        self.path = directory / LOCK_FILE
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)

    def __enter__(self) -> "_DestinationLock":
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(self.fd)
            raise ESRLockedError(
                f"another rebuild owns {self.path}"
            ) from exc
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
        finally:
            os.close(self.fd)


def rebuild_volume(options: RebuildOptions) -> RebuildResult:
    source_directory = Path(options.source_directory)
    destination_directory = Path(options.destination_directory)
    if options.mode not in (MODE_PRESERVE, MODE_REENCRYPT):
        raise ESRError(f"unknown migration mode: {options.mode}")
    if options.fault_kind not in (None, FAULT_KILL_AFTER_WRITE):
        raise ESRError(f"unknown fault kind: {options.fault_kind}")

    started = time.monotonic()
    source_meta = read_meta(source_directory)
    source_key = options.source_key or read_key(source_directory)
    block_count = int(source_meta["block_count"])

    destination_directory.mkdir(parents=True, exist_ok=True)
    with _DestinationLock(destination_directory):
        if options.force:
            for name in (DATA_FILE, CHECKPOINT_FILE, META_FILE, KEY_FILE):
                try:
                    (destination_directory / name).unlink()
                except FileNotFoundError:
                    pass

        destination_meta_path = destination_directory / META_FILE
        if destination_meta_path.exists():
            destination_meta = read_meta(destination_directory)
            if (
                destination_meta["block_count"] != block_count
                or destination_meta["payload_size"]
                != source_meta["payload_size"]
                or destination_meta["frame_size"]
                != source_meta["frame_size"]
                or destination_meta["volume_id"] != source_meta["volume_id"]
                or destination_meta["slot_size"]
                < destination_meta["frame_size"]
            ):
                raise ESRFormatError("existing destination is incompatible")
            destination_key = options.destination_key or read_key(
                destination_directory
            )
        else:
            destination_meta = dict(source_meta)
            destination_meta.update(
                {
                    "slot_size": expanded_slot_size(
                        source_meta["payload_size"]
                    ),
                    "frame_size": frame_size(source_meta["payload_size"]),
                    "layout_generation": int(
                        source_meta["layout_generation"]
                    )
                    + 1,
                    "key_id": options.destination_key_id
                    or (
                        int(source_meta["key_id"])
                        if options.mode == MODE_PRESERVE
                        else int(source_meta["key_id"]) + 1
                    ),
                    "state": "building",
                }
            )
            if options.destination_key is not None:
                destination_key = options.destination_key
            elif options.mode == MODE_PRESERVE:
                destination_key = source_key
            else:
                destination_key = os.urandom(KEY_SIZE)
            write_key(destination_directory, destination_key)
            write_meta(destination_directory, destination_meta)

        source_fd = os.open(source_directory / DATA_FILE, os.O_RDONLY)
        destination_fd = os.open(
            destination_directory / DATA_FILE,
            os.O_RDWR | os.O_CREAT,
            0o600,
        )
        bitmap = bytearray(checkpoint_bitmap_bytes(block_count))
        try:
            loaded_bitmap, checkpoint_complete = load_checkpoint(
                destination_directory, destination_meta
            )
            bitmap[:] = loaded_bitmap

            chunk_size = max(8, int(options.checkpoint_every or 64))
            chunk_size = (chunk_size + 7) & ~7
            limit = block_count
            if options.max_blocks and 0 < options.max_blocks < block_count:
                limit = int(options.max_blocks)
            chunk_count = max(1, (limit + chunk_size - 1) // chunk_size)

            worker_count = int(options.worker_count or 0)
            if worker_count == 0:
                cpu_count = os.cpu_count() or 1
                if int(source_meta["payload_size"]) < 65536:
                    worker_count = 1
                else:
                    worker_count = min(8, cpu_count)
            worker_count = max(1, min(MAX_WORKERS, worker_count))

            stats_lock = threading.Lock()
            checkpoint_lock = threading.Lock()
            cancel_event = threading.Event()
            stats = {"processed": 0, "skipped": 0}

            def process_chunk(chunk_index: int) -> None:
                begin = chunk_index * chunk_size
                end = min(begin + chunk_size, limit)
                if begin >= limit:
                    return
                local_processed = 0
                local_skipped = 0
                for block_id in range(begin, end):
                    if cancel_event.is_set():
                        raise ESRError("rebuild cancelled after a chunk failure")
                    if bitmap_get(bitmap, block_id):
                        local_skipped += 1
                        continue

                    frame, _header = read_frame_at(
                        source_fd, source_meta, block_id
                    )
                    plaintext, _fields = open_frame(
                        source_key, source_meta, block_id, frame
                    )
                    if not validate_plaintext(plaintext, block_id):
                        raise ESRFormatError(
                            f"source plaintext marker mismatch at {block_id}"
                        )

                    if options.mode == MODE_PRESERVE:
                        output_frame = frame
                    else:
                        output_frame = seal_frame(
                            destination_key,
                            destination_meta,
                            block_id,
                            1,
                            plaintext,
                        )

                    write_all_at(
                        destination_fd,
                        block_id * int(destination_meta["slot_size"]),
                        output_frame,
                    )

                    if (
                        options.fault_kind == FAULT_KILL_AFTER_WRITE
                        and options.fault_at_block == block_id
                    ):
                        os.kill(os.getpid(), signal.SIGKILL)

                    if options.progress is not None:
                        options.progress(block_id)
                    local_processed += 1

                os.fsync(destination_fd)
                with checkpoint_lock:
                    for block_id in range(begin, end):
                        bitmap_set(bitmap, block_id)
                    save_checkpoint(
                        destination_directory,
                        destination_meta,
                        bitmap,
                        False,
                        options.mode,
                        chunk_size,
                    )
                with stats_lock:
                    stats["processed"] += local_processed
                    stats["skipped"] += local_skipped

            first_error: Exception | None = None
            with ThreadPoolExecutor(max_workers=worker_count) as executor:
                futures = [
                    executor.submit(process_chunk, index)
                    for index in range(chunk_count)
                ]
                for future in as_completed(futures):
                    try:
                        future.result()
                    except Exception as exc:  # noqa: BLE001 - reported to caller
                        if first_error is None:
                            first_error = exc
                        cancel_event.set()
            if first_error is not None:
                raise first_error

            interrupted = limit < block_count
            with checkpoint_lock:
                save_checkpoint(
                    destination_directory,
                    destination_meta,
                    bitmap,
                    not interrupted,
                    options.mode,
                    chunk_size,
                )
            destination_meta["state"] = (
                "building" if interrupted else "ready"
            )
            write_meta(destination_directory, destination_meta)

            elapsed = time.monotonic() - started
            logical_bytes = block_count * int(source_meta["payload_size"])
            return RebuildResult(
                total_blocks=block_count,
                processed_blocks=stats["processed"],
                skipped_blocks=stats["skipped"],
                checkpoint_blocks=bitmap_popcount(bitmap),
                elapsed_seconds=elapsed,
                throughput_mib_per_second=(
                    (logical_bytes / (1024 * 1024)) / elapsed
                    if elapsed > 0
                    else 0.0
                ),
                resumed=bitmap_popcount(bitmap) != 0 or checkpoint_complete,
                interrupted=interrupted,
            )
        finally:
            os.close(source_fd)
            os.close(destination_fd)


def _print_key_hex(key: bytes) -> None:
    print(key.hex())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Encrypted storage expansion rebuild reference engine"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init", help="create a source volume")
    init_parser.add_argument("--dir", required=True)
    init_parser.add_argument("--blocks", type=int, default=1024)
    init_parser.add_argument("--payload-size", type=int,
                             default=DEFAULT_PAYLOAD_SIZE)
    init_parser.add_argument("--seed", type=int, default=1)
    init_parser.add_argument("--key-id", type=int, default=1)
    init_parser.add_argument("--key-hex")
    init_parser.add_argument("--force", action="store_true")

    rebuild_parser = subparsers.add_parser("rebuild", help="rebuild a volume")
    rebuild_parser.add_argument("--source", required=True)
    rebuild_parser.add_argument("--dest", required=True)
    rebuild_parser.add_argument("--workers", type=int, default=0)
    rebuild_parser.add_argument("--checkpoint-every", type=int,
                                default=DEFAULT_CHECKPOINT_EVERY)
    rebuild_parser.add_argument("--mode", choices=[MODE_PRESERVE,
                                                  MODE_REENCRYPT],
                                default=MODE_PRESERVE)
    rebuild_parser.add_argument("--force", action="store_true")
    rebuild_parser.add_argument("--stop-after", type=int, default=0)
    rebuild_parser.add_argument("--kill-after-blocks", type=int,
                                default=None)
    rebuild_parser.add_argument("--dest-key-hex")
    rebuild_parser.add_argument("--dest-key-id", type=int, default=0)

    verify_parser = subparsers.add_parser("verify", help="verify a volume")
    verify_parser.add_argument("--dir", required=True)

    compare_parser = subparsers.add_parser(
        "compare", help="decrypt and compare source and destination"
    )
    compare_parser.add_argument("--source", required=True)
    compare_parser.add_argument("--dest", required=True)

    bench_parser = subparsers.add_parser(
        "bench", help="compare parallel rebuild with serial baseline"
    )
    bench_parser.add_argument("--blocks", type=int, default=512)
    bench_parser.add_argument("--payload-size", type=int,
                             default=262144)
    bench_parser.add_argument("--workers", type=int, default=8)
    bench_parser.add_argument("--runs", type=int, default=3)
    bench_parser.add_argument("--workdir", default="/dev/shm")
    bench_parser.add_argument("--keep", action="store_true")

    return parser


def command_init(args: argparse.Namespace) -> int:
    key = parse_hex_key(args.key_hex) if args.key_hex else None
    meta, generated_key = init_source(
        InitSourceOptions(
            directory=args.dir,
            key=key,
            key_id=args.key_id,
            block_count=args.blocks,
            payload_size=args.payload_size,
            seed=args.seed,
            force=args.force,
        )
    )
    print(
        f"INIT_OK directory={args.dir} blocks={meta['block_count']} "
        f"payload={meta['payload_size']} slot={meta['slot_size']} "
        f"key_id={meta['key_id']}"
    )
    if args.key_hex is None:
        print("KEY_HEX=", end="")
        _print_key_hex(generated_key)
    return 0


def command_rebuild(args: argparse.Namespace) -> int:
    destination_key = (
        parse_hex_key(args.dest_key_hex) if args.dest_key_hex else None
    )
    options = RebuildOptions(
        source_directory=args.source,
        destination_directory=args.dest,
        destination_key=destination_key,
        destination_key_id=args.dest_key_id,
        worker_count=args.workers,
        checkpoint_every=args.checkpoint_every,
        mode=args.mode,
        force=args.force,
        max_blocks=args.stop_after,
        fault_at_block=args.kill_after_blocks,
        fault_kind=(
            FAULT_KILL_AFTER_WRITE if args.kill_after_blocks is not None
            else None
        ),
    )
    result = rebuild_volume(options)
    print(
        f"REBUILD_OK total={result.total_blocks} "
        f"processed={result.processed_blocks} skipped={result.skipped_blocks} "
        f"checkpoint={result.checkpoint_blocks} "
        f"seconds={result.elapsed_seconds:.3f} "
        f"mibps={result.throughput_mib_per_second:.2f} "
        f"resumed={int(result.resumed)} interrupted={int(result.interrupted)}"
    )
    return 2 if result.interrupted else 0


def command_verify(args: argparse.Namespace) -> int:
    try:
        report = verify_volume(args.dir)
    except ESRVerificationError as exc:
        print(
            f"VERIFY_FAILED directory={args.dir} checked="
            f"{exc.report.checked_blocks} failed={exc.report.failed_blocks}"
        )
        return 1
    print(
        f"VERIFY_OK directory={args.dir} checked={report.checked_blocks} "
        f"failed={report.failed_blocks}"
    )
    return 0


def command_compare(args: argparse.Namespace) -> int:
    report = compare_volumes(args.source, None, args.dest, None)
    print(
        f"COMPARE_OK source={args.source} dest={args.dest} "
        f"checked={report.checked_blocks} failed={report.failed_blocks}"
    )
    return 0


def command_bench(args: argparse.Namespace) -> int:
    if args.blocks <= 0 or not MIN_PAYLOAD_SIZE <= args.payload_size <= MAX_PAYLOAD_SIZE:
        raise ESRError("invalid benchmark size")
    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    bench_dir = Path(tempfile.mkdtemp(prefix="esr-bench-", dir=workdir))
    try:
        source = bench_dir / "src"
        baseline = bench_dir / "baseline"
        optimized = bench_dir / "optimized"
        bench_key = bytes((index * 7 + 3) & 0xFF for index in range(KEY_SIZE))
        init_source(
            InitSourceOptions(
                directory=source,
                key=bench_key,
                key_id=1,
                block_count=args.blocks,
                payload_size=args.payload_size,
                seed=82212,
                force=True,
            )
        )
        runs = max(1, int(args.runs))

        def run_variant(destination: Path, workers: int) -> list[RebuildResult]:
            results: list[RebuildResult] = []
            for _ in range(runs):
                result = rebuild_volume(
                    RebuildOptions(
                        source_directory=source,
                        destination_directory=destination,
                        source_key=bench_key,
                        destination_key=bench_key,
                        destination_key_id=1,
                        worker_count=workers,
                        checkpoint_every=64,
                        mode=MODE_PRESERVE,
                        force=True,
                    )
                )
                results.append(result)
            compare_volumes(source, bench_key, destination, bench_key)
            return results

        baseline_results = run_variant(baseline, 1)
        optimized_results = run_variant(
            optimized, args.workers or 8
        )
        baseline_speeds = [
            result.throughput_mib_per_second for result in baseline_results
        ]
        optimized_speeds = [
            result.throughput_mib_per_second for result in optimized_results
        ]
        baseline_best = max(baseline_speeds)
        optimized_best = max(optimized_speeds)
        baseline_median = statistics.median(baseline_speeds)
        optimized_median = statistics.median(optimized_speeds)
        ratio_best = (
            optimized_best / baseline_best if baseline_best > 0 else 0.0
        )
        ratio_median = (
            optimized_median / baseline_median
            if baseline_median > 0
            else 0.0
        )

        print(
            f"BENCH_OK blocks={args.blocks} payload={args.payload_size} "
            f"workers={args.workers or 8} runs={runs}"
        )
        for index, speed in enumerate(baseline_speeds, start=1):
            print(f"BASELINE_RUN{index}_MIBPS={speed:.3f}")
        for index, speed in enumerate(optimized_speeds, start=1):
            print(f"REBUILD_RUN{index}_MIBPS={speed:.3f}")
        print(
            f"BASELINE_BEST_MIBPS={baseline_best:.3f} "
            f"MEDIAN_MIBPS={baseline_median:.3f}"
        )
        print(
            f"REBUILD_BEST_MIBPS={optimized_best:.3f} "
            f"MEDIAN_MIBPS={optimized_median:.3f}"
        )
        print(
            f"RATIO_BEST={ratio_best:.4f} RATIO_MEDIAN={ratio_median:.4f} "
            "threshold=0.9000"
        )
        if args.keep:
            print(f"BENCH_DIR={bench_dir}")
        if ratio_best < 0.90:
            print("benchmark throughput ratio below 90%", file=sys.stderr)
            return 1
        return 0
    finally:
        if not args.keep:
            import shutil

            shutil.rmtree(bench_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            return command_init(args)
        if args.command == "rebuild":
            return command_rebuild(args)
        if args.command == "verify":
            return command_verify(args)
        if args.command == "compare":
            return command_compare(args)
        if args.command == "bench":
            return command_bench(args)
    except ESRError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("ERROR: interrupted", file=sys.stderr)
        return 130
    parser.error(f"unknown command {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
