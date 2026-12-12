#!/usr/bin/env python3
from __future__ import annotations

import os
import subprocess
import sys
import signal
import tempfile
import threading
import traceback
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import esr


KEY = bytes((index * 7 + 3) & 0xFF for index in range(esr.KEY_SIZE))
CLI = Path(__file__).resolve().parent / "esr.py"


class TestRunner:
    def __init__(self, root: Path):
        self.root = root
        self.failures: list[str] = []

    def check(self, condition: bool, message: str) -> None:
        if not condition:
            raise AssertionError(message)

    def init(self, name: str, blocks: int = 128,
             payload: int = esr.DEFAULT_PAYLOAD_SIZE, seed: int = 101):
        directory = self.root / name
        meta, key = esr.init_source(
            esr.InitSourceOptions(
                directory=directory,
                key=KEY,
                key_id=1,
                block_count=blocks,
                payload_size=payload,
                seed=seed,
                force=True,
            )
        )
        self.check(key == KEY, "source key mismatch")
        return directory, meta

    def rebuild(self, source: Path, dest: Path, **kwargs):
        options = esr.RebuildOptions(
            source_directory=source,
            destination_directory=dest,
            source_key=KEY,
            destination_key=kwargs.pop("destination_key", KEY),
            destination_key_id=kwargs.pop("destination_key_id", 1),
            force=kwargs.pop("force", True),
            **kwargs,
        )
        return esr.rebuild_volume(options)


def test_layout_modes(runner: TestRunner) -> None:
    source, source_meta = runner.init("layout-source", 128, seed=101)
    runner.check(
        source_meta["slot_size"] == esr.frame_size(
            esr.DEFAULT_PAYLOAD_SIZE
        ),
        "source should use compact frame slots",
    )
    runner.check(
        esr.expanded_slot_size(esr.DEFAULT_PAYLOAD_SIZE)
        > source_meta["slot_size"],
        "expanded destination slot should be larger",
    )

    preserved = runner.root / "layout-preserved"
    result = runner.rebuild(
        source,
        preserved,
        worker_count=4,
        checkpoint_every=16,
        mode=esr.MODE_PRESERVE,
    )
    runner.check(result.processed_blocks == 128, "preserve processed count")
    runner.check(result.checkpoint_blocks == 128, "preserve checkpoint count")
    report = esr.verify_volume(preserved, KEY)
    runner.check(report.failed_blocks == 0 and report.checked_blocks == 128,
                 "preserved volume verifies")
    report = esr.compare_volumes(source, KEY, preserved, KEY)
    runner.check(report.failed_blocks == 0, "preserved plaintext matches")
    dest_meta = esr.read_meta(preserved)
    runner.check(
        dest_meta["slot_size"]
        == esr.expanded_slot_size(esr.DEFAULT_PAYLOAD_SIZE),
        "destination uses expanded layout",
    )

    reencrypted = runner.root / "layout-reencrypted"
    new_key = bytearray(KEY)
    new_key[-1] ^= 0x5A
    new_key = bytes(new_key)
    result = runner.rebuild(
        source,
        reencrypted,
        destination_key=new_key,
        destination_key_id=2,
        worker_count=3,
        checkpoint_every=16,
        mode=esr.MODE_REENCRYPT,
    )
    runner.check(result.checkpoint_blocks == 128, "reencrypt checkpoint")
    report = esr.verify_volume(reencrypted, new_key)
    runner.check(report.failed_blocks == 0, "reencrypted volume verifies")
    report = esr.compare_volumes(source, KEY, reencrypted, new_key)
    runner.check(report.failed_blocks == 0, "reencrypted plaintext matches")
    print("  ok layout, preserve and reencrypt")


def test_checkpoint_resume(runner: TestRunner) -> None:
    source, _ = runner.init("resume-source", 256, seed=202)
    destination = runner.root / "resume-dest"

    first = runner.rebuild(
        source,
        destination,
        worker_count=2,
        checkpoint_every=8,
        max_blocks=64,
    )
    runner.check(first.interrupted is True, "limited rebuild reports interrupted")
    runner.check(first.checkpoint_blocks == 64, "first checkpoint has 64 blocks")
    checkpoint = esr.load_checkpoint(destination, esr.read_meta(destination))[0]
    runner.check(esr.bitmap_popcount(checkpoint) == 64, "bitmap has 64 bits")

    second = runner.rebuild(
        source,
        destination,
        worker_count=4,
        checkpoint_every=8,
        force=False,
    )
    runner.check(second.interrupted is False, "resume completes")
    runner.check(second.checkpoint_blocks == 256, "full checkpoint after resume")
    runner.check(second.skipped_blocks == 64, "resume skips checkpointed blocks")
    runner.check(second.processed_blocks == 192, "resume processes remainder")
    report = esr.compare_volumes(source, KEY, destination, KEY)
    runner.check(report.failed_blocks == 0, "resumed data matches source")

    third = runner.rebuild(
        source,
        destination,
        worker_count=4,
        checkpoint_every=8,
        force=False,
    )
    runner.check(third.processed_blocks == 0, "idempotent rerun processes nothing")
    runner.check(third.skipped_blocks == 256, "idempotent rerun skips all")
    print("  ok checkpoint resume and idempotent rerun")


def test_tamper_detection(runner: TestRunner) -> None:
    source, _ = runner.init("tamper-source", 64, seed=303)
    destination = runner.root / "tamper-dest"
    runner.rebuild(source, destination, worker_count=1, checkpoint_every=8)
    meta = esr.read_meta(destination)
    data_path = destination / esr.DATA_FILE
    offset = 3 * meta["slot_size"] + esr.HEADER_SIZE + 64
    with data_path.open("r+b") as handle:
        handle.seek(offset)
        original = handle.read(1)
        handle.seek(offset)
        handle.write(bytes([original[0] ^ 0xFF]))

    try:
        esr.verify_volume(destination, KEY)
    except esr.ESRVerificationError as exc:
        runner.check(exc.report.failed_blocks > 0, "tampered block counted")
    else:
        raise AssertionError("tampered ciphertext was accepted")
    print("  ok corrupted ciphertext is rejected")


def test_concurrent_access(runner: TestRunner) -> None:
    source, _ = runner.init("concurrency-source", 1024, seed=404)
    destination = runner.root / "concurrency-dest"
    stop = threading.Event()
    reader_errors: list[BaseException] = []

    def reader() -> None:
        while not stop.is_set():
            try:
                esr.verify_volume(source, KEY)
            except BaseException as exc:  # noqa: BLE001 - collected by test
                reader_errors.append(exc)
                return

    readers = [threading.Thread(target=reader) for _ in range(4)]
    for thread in readers:
        thread.start()
    result = runner.rebuild(
        source,
        destination,
        worker_count=8,
        checkpoint_every=32,
    )
    stop.set()
    for thread in readers:
        thread.join()
    runner.check(not reader_errors, f"concurrent source readers failed: {reader_errors}")
    runner.check(result.checkpoint_blocks == 1024, "concurrent rebuild complete")

    verifier_errors: list[BaseException] = []

    def verifier() -> None:
        try:
            esr.verify_volume(destination, KEY)
        except BaseException as exc:  # noqa: BLE001 - collected by test
            verifier_errors.append(exc)

    verifiers = [threading.Thread(target=verifier) for _ in range(16)]
    for thread in verifiers:
        thread.start()
    for thread in verifiers:
        thread.join()
    runner.check(not verifier_errors, f"parallel verifiers failed: {verifier_errors}")
    report = esr.compare_volumes(source, KEY, destination, KEY)
    runner.check(report.failed_blocks == 0, "concurrent rebuild data matches")
    print("  ok concurrent readers and 16 parallel verifiers")


def test_ten_consecutive_rebuilds(runner: TestRunner) -> None:
    source, _ = runner.init("ten-source", 256, seed=505)
    for iteration in range(10):
        destination = runner.root / f"ten-{iteration:02d}"
        if iteration % 2 == 0:
            mode = esr.MODE_PRESERVE
            destination_key = KEY
            destination_key_id = 1
        else:
            mode = esr.MODE_REENCRYPT
            destination_key = bytearray(KEY)
            destination_key[0] = iteration + 1
            destination_key = bytes(destination_key)
            destination_key_id = 100 + iteration
        result = runner.rebuild(
            source,
            destination,
            destination_key=destination_key,
            destination_key_id=destination_key_id,
            worker_count=1 + (iteration % 8),
            checkpoint_every=8 + (iteration % 8) * 8,
            mode=mode,
        )
        runner.check(result.checkpoint_blocks == 256,
                     f"iteration {iteration} completed all blocks")
        report = esr.compare_volumes(
            source, KEY, destination, destination_key
        )
        runner.check(report.failed_blocks == 0,
                     f"iteration {iteration} data mismatch")
    print("  ok ten consecutive rebuilds with alternating modes")


def test_sigkill_resume_subprocess(runner: TestRunner) -> None:
    source, _ = runner.init("crash-source", 512, seed=606)
    destination = runner.root / "crash-dest"
    killed = subprocess.run(
        [
            sys.executable, str(CLI), "rebuild",
            "--source", str(source),
            "--dest", str(destination),
                "--workers", "1",
            "--checkpoint-every", "16",
            "--mode", "preserve",
            "--force",
            "--kill-after-blocks", "123",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    runner.check(
        killed.returncode in (-signal.SIGKILL, 137),
        f"fault process should be killed: rc={killed.returncode} "
        f"stderr={killed.stderr}",
    )
    checkpoint, complete = esr.load_checkpoint(
        destination, esr.read_meta(destination)
    )
    runner.check(complete is False, "crashed run leaves incomplete checkpoint")
    runner.check(
        esr.bitmap_popcount(checkpoint) == 112,
        "seven complete 16-block chunks are durable before the crash",
    )

    resumed = subprocess.run(
        [
            sys.executable, str(CLI), "rebuild",
            "--source", str(source),
            "--dest", str(destination),
            "--workers", "4",
            "--checkpoint-every", "16",
            "--mode", "preserve",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    runner.check(resumed.returncode == 0,
                 f"resume CLI failed: {resumed.stdout}\n{resumed.stderr}")
    runner.check("REBUILD_OK" in resumed.stdout, "resume reports success")
    report = esr.compare_volumes(source, KEY, destination, KEY)
    runner.check(report.failed_blocks == 0, "crashed-then-resumed data matches")
    print("  ok real SIGKILL followed by CLI resume")


def test_cross_process_lock(runner: TestRunner) -> None:
    source, _ = runner.init("lock-source", 64, seed=707)
    destination = runner.root / "lock-dest"
    destination.mkdir()
    module_directory = str(Path(__file__).resolve().parent)
    holder_code = (
        "import sys, time\n"
        f"sys.path.insert(0, {module_directory!r})\n"
        "from pathlib import Path\n"
        "import esr\n"
        f"with esr._DestinationLock(Path({str(destination)!r})):\n"
        "    time.sleep(1.5)\n"
    )
    holder = subprocess.Popen(
        [sys.executable, "-c", holder_code],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(0.35)
    try:
        try:
            runner.rebuild(source, destination, worker_count=1, force=True)
        except esr.ESRLockedError:
            pass
        else:
            raise AssertionError("contending rebuild acquired the destination lock")
    finally:
        holder.terminate()
        try:
            holder.wait(timeout=5)
        except subprocess.TimeoutExpired:
            holder.kill()
            holder.wait(timeout=5)
        if holder.returncode not in (0, -signal.SIGTERM):
            raise AssertionError(
                f"lock holder failed: rc={holder.returncode} "
                f"stderr={holder.stderr.read()}"
            )
    print("  ok cross-process flock rejects concurrent rebuild")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="esr-py-test-") as temporary:
        root = Path(temporary)
        runner = TestRunner(root)
        tests = [
            test_layout_modes,
            test_checkpoint_resume,
            test_tamper_detection,
            test_concurrent_access,
            test_ten_consecutive_rebuilds,
            test_sigkill_resume_subprocess,
            test_cross_process_lock,
        ]
        for test in tests:
            print(f"RUN {test.__name__}")
            try:
                test(runner)
            except Exception:
                traceback.print_exc()
                print(f"FAIL {test.__name__}")
                return 1
    print("ALL_ESR_PY_TESTS_PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
