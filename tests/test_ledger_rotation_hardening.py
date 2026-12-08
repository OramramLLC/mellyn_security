"""
Regression tests for the second ledger-hardening round on segment rotation and the writer lease:

1. A POSIX crash between `link(active, segment)` and `unlink(active)` no longer bricks the writer.
2. A missing or empty active ledger is resumed only with a matching rotation marker (no truncation laundering).
3. Files derived from a segment (`.seg-000001.bak`, `.gz`, `~`) no longer refuse startup and verification.
4. A raising append observer no longer turns a committed audit write into an error.
5. A writer whose `.writer.lock` was deleted or replaced stops appending.
6. Verifying a ledger while its writer rotates segments no longer reports false INVALID results.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from mellyn.audit import AuditChainError, AuditLogger, verify_gateway_audit_file  # noqa: E402
from mellyn.core import audit_storage  # noqa: E402
from mellyn.core.audit import (  # noqa: E402
    CoreAuditLedger,
    LedgerIntegrityError,
    LedgerRotationBusyError,
    LedgerWriterLockError,
    RotationMarker,
    discover_ledger_segments,
    rotation_marker_path_for,
    segment_path_for,
    verify_ledger_chain_core,
    write_rotation_marker,
)


def _event(i: int) -> dict[str, object]:
    return {"event_type": "probe", "n": i}


def _verifies(path: Path) -> bool:
    try:
        return verify_gateway_audit_file(path).valid
    except AuditChainError:  # e.g. the active file does not exist
        return False


class _TempDirCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def _ledger(self, name: str, entries: int, *, max_entries: int = 3) -> Path:
        path = self.root / name
        logger, handle = AuditLogger.open_chained(path, source="authorizer", max_segment_entries=max_entries)
        for i in range(entries):
            logger.record_taint(session_id="s", taint_count=i, taint_sources=(f"t:{i}",))
        handle.close()
        return path


class TestInterruptedRotationRecovery(_TempDirCase):
    def _marker_for_active(self, path: Path, segment_index: int) -> RotationMarker:
        check = verify_ledger_chain_core(path)
        assert check.last_seq is not None and check.last_hash is not None
        return RotationMarker(
            segment_name=segment_path_for(path, segment_index).name,
            segment_index=segment_index,
            segment_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
            last_seq=check.last_seq,
            last_hash=check.last_hash,
        )

    def _assert_recovers(self, path: Path, *, expected_entries: int) -> None:
        logger, handle = AuditLogger.open_chained(path, source="authorizer", exclusive_writer=True)
        logger.record_taint(session_id="s", taint_count=99, taint_sources=("after",))
        handle.close()
        verified = verify_gateway_audit_file(path)
        self.assertTrue(verified.valid, verified.reason)
        self.assertEqual(verified.entry_count, expected_entries)
        self.assertFalse(rotation_marker_path_for(path).exists())

    def test_hardlink_left_by_crash_between_link_and_unlink_is_completed(self) -> None:
        path = self._ledger("link.jsonl", 3)  # at the threshold; the next append would rotate
        write_rotation_marker(path, self._marker_for_active(path, 1))
        os.link(path, segment_path_for(path, 1))  # crash here: unlink(active) never ran

        self.assertFalse(verify_gateway_audit_file(path).valid)
        # 3 entries + continuation record + the new entry.
        self._assert_recovers(path, expected_entries=5)
        self.assertEqual(len(discover_ledger_segments(path)), 1)

    def test_hardlink_leftover_without_marker_from_older_version_is_completed(self) -> None:
        path = self._ledger("link_old.jsonl", 3)
        os.link(path, segment_path_for(path, 1))
        self._assert_recovers(path, expected_entries=5)

    def test_byte_copy_of_newest_segment_is_not_mistaken_for_a_hardlink(self) -> None:
        path = self._ledger("copy.jsonl", 3)
        segment_path_for(path, 1).write_bytes(path.read_bytes())
        with self.assertRaises(AuditChainError):
            AuditLogger.open_chained(path, source="authorizer")
        self.assertTrue(path.is_file())

    def test_move_failure_leaves_no_marker(self) -> None:
        path = self.root / "busy.jsonl"
        ledger = CoreAuditLedger(path, source="authorizer", max_segment_entries=2, keep_open=True)
        self.addCleanup(ledger.close)
        ledger.append(_event(0))
        ledger.append(_event(1))
        with mock.patch("mellyn.core.audit._move_to_segment", side_effect=LedgerRotationBusyError("simulated busy")):
            ledger.append(_event(2))
        self.assertEqual(ledger.rotation_deferrals, 1)
        self.assertFalse(rotation_marker_path_for(path).exists())

    def test_completed_rotation_leaves_no_marker(self) -> None:
        path = self._ledger("done.jsonl", 7)
        self.assertEqual(len(discover_ledger_segments(path)), 2)
        self.assertFalse(rotation_marker_path_for(path).exists())


class TestTruncationIsNotLaundered(_TempDirCase):
    def _assert_refused_and_stays_invalid(self, path: Path) -> None:
        self.assertFalse(_verifies(path))
        with self.assertRaisesRegex(AuditChainError, "no rotation marker"):
            AuditLogger.open_chained(path, source="authorizer", exclusive_writer=True)
        # The refused open must not have repaired anything behind the operator's back.
        self.assertFalse(_verifies(path))

    def test_emptied_active_ledger_is_refused(self) -> None:
        path = self._ledger("empty.jsonl", 5)  # seg-000001 (3) + active (continuation + 1)
        path.write_bytes(b"")
        self._assert_refused_and_stays_invalid(path)

    def test_deleted_active_ledger_is_refused(self) -> None:
        path = self._ledger("deleted.jsonl", 5)
        path.unlink()
        self._assert_refused_and_stays_invalid(path)

    def test_deleted_newest_segment_and_active_is_refused(self) -> None:
        path = self._ledger("tail.jsonl", 10)
        segments = discover_ledger_segments(path)
        segments[-1].unlink()
        path.write_bytes(b"")
        self._assert_refused_and_stays_invalid(path)

    def test_marker_for_a_different_segment_does_not_vouch(self) -> None:
        path = self._ledger("stale.jsonl", 10)
        segments = discover_ledger_segments(path)
        check = verify_ledger_chain_core(path)
        assert check.last_seq is not None and check.last_hash is not None
        write_rotation_marker(
            path,
            RotationMarker(
                segment_name=segments[-1].name,
                segment_index=len(segments),
                segment_sha256="0" * 64,  # does not match the segment's bytes
                last_seq=check.last_seq,
                last_hash=check.last_hash,
            ),
        )
        path.write_bytes(b"")
        with self.assertRaisesRegex(AuditChainError, "no rotation marker"):
            AuditLogger.open_chained(path, source="authorizer")

    def test_anchor_still_applies(self) -> None:
        path = self._ledger("anchored.jsonl", 5)
        logger, handle = AuditLogger.open_chained(path, source="authorizer")
        head = logger.head
        handle.close()
        assert head is not None
        _, handle = AuditLogger.open_chained(path, source="authorizer", anchor=head)
        handle.close()


class TestDerivedSegmentFiles(_TempDirCase):
    def test_backup_and_compressed_copies_are_ignored(self) -> None:
        path = self._ledger("derived.jsonl", 7)
        seg1 = segment_path_for(path, 1)
        for suffix in (".bak", ".gz", "~", ".swp"):
            seg1.with_name(seg1.name + suffix).write_bytes(b"not a ledger")
        self.assertEqual(len(discover_ledger_segments(path)), 2)
        self.assertTrue(verify_gateway_audit_file(path).valid)
        _, handle = AuditLogger.open_chained(path, source="authorizer", exclusive_writer=True)
        handle.close()

    def test_malformed_segment_names_still_fail_closed(self) -> None:
        path = self._ledger("malformed.jsonl", 4)
        for bad in (".seg-notanumber", ".seg-1", ".seg-0000001"):
            stray = path.with_name(path.name + bad)
            stray.write_bytes(b"{}\n")
            with self.subTest(bad=bad):
                self.assertFalse(verify_gateway_audit_file(path).valid)
                with self.assertRaises(AuditChainError):
                    AuditLogger.open_chained(path, source="authorizer")
            stray.unlink()

    def test_hiding_the_newest_segment_under_a_derived_name_is_detected(self) -> None:
        path = self._ledger("hidden.jsonl", 7)
        seg2 = segment_path_for(path, 2)
        seg2.rename(seg2.with_name(seg2.name + ".bak"))
        self.assertFalse(_verifies(path))
        with self.assertRaises(AuditChainError):
            AuditLogger.open_chained(path, source="authorizer")


class TestAppendObserver(_TempDirCase):
    def test_raising_observer_does_not_fail_a_committed_append(self) -> None:
        path = self.root / "observer.jsonl"
        logger, handle = AuditLogger.open_chained(path, source="authorizer")
        self.addCleanup(handle.close)

        def _boom(_ms: float) -> None:
            raise RuntimeError("metrics backend down")

        logger.set_append_observer(_boom)
        logger.record_taint(session_id="s", taint_count=1, taint_sources=("t",))
        logger.record_taint(session_id="s", taint_count=2, taint_sources=("t",))
        handle.close()
        verified = verify_gateway_audit_file(path)
        self.assertTrue(verified.valid, verified.reason)
        self.assertEqual(verified.entry_count, 2)


class TestWriterLeaseOwnership(_TempDirCase):
    def test_replaced_lease_file_stops_the_displaced_writer(self) -> None:
        path = self.root / "lease.jsonl"
        ledger = CoreAuditLedger(path, source="authorizer", exclusive_writer=True, keep_open=True)
        self.addCleanup(ledger.close)
        ledger.append(_event(0))
        real_identity = audit_storage._file_identity

        def _replaced(p: Path) -> tuple[int, int] | None:
            if p.name.endswith(".writer.lock"):
                return (-1, -1)
            return real_identity(p)

        with mock.patch.object(audit_storage, "_file_identity", _replaced):
            with self.assertRaisesRegex(LedgerWriterLockError, "deleted or replaced while held"):
                ledger.append(_event(1))
        ledger.append(_event(2))  # the lease file is back: appending resumes
        self.assertEqual(verify_ledger_chain_core(path).entry_count, 2)

    @unittest.skipUnless(os.name == "posix", "POSIX lets an open, locked file be deleted")
    def test_deleted_lease_file_lets_a_successor_in_and_stops_the_old_writer(self) -> None:
        path = self.root / "lease_posix.jsonl"
        logger, handle = AuditLogger.open_chained(path, source="authorizer", exclusive_writer=True)
        self.addCleanup(handle.close)
        logger.record_taint(session_id="s", taint_count=0, taint_sources=("t",))
        path.with_name(path.name + ".writer.lock").unlink()

        code = (
            "import sys;from pathlib import Path;from mellyn.audit import AuditLogger;"
            "l,h=AuditLogger.open_chained(Path(sys.argv[1]),source='authorizer',exclusive_writer=True);"
            "l.record_taint(session_id='s2',taint_count=1,taint_sources=('t',));h.close();print('OK')"
        )
        env = {**os.environ, "PYTHONPATH": str(SRC_DIR)}
        out = subprocess.run(  # noqa: S603 - fixed interpreter and inline code
            [sys.executable, "-c", code, str(path)], capture_output=True, text=True, env=env
        )
        self.assertEqual(out.stdout.strip(), "OK", out.stderr)

        with self.assertRaisesRegex(AuditChainError, "deleted or replaced while held"):
            logger.record_taint(session_id="s", taint_count=2, taint_sources=("t",))
        handle.close()
        verified = verify_gateway_audit_file(path)
        self.assertTrue(verified.valid, verified.reason)
        self.assertEqual(verified.entry_count, 2)


class TestVerifierDuringRotation(_TempDirCase):
    def test_concurrent_rotation_does_not_produce_false_invalid(self) -> None:
        path = self.root / "race.jsonl"
        ledger = CoreAuditLedger(path, source="authorizer", max_segment_entries=2, keep_open=True)
        self.addCleanup(ledger.close)
        ledger.append(_event(-1))
        stop = threading.Event()
        errors: list[BaseException] = []

        def _writer() -> None:
            i = 0
            try:
                while not stop.is_set() and ledger.rotation_count < 40:
                    ledger.append(_event(i))
                    i += 1
            except BaseException as exc:
                errors.append(exc)

        thread = threading.Thread(target=_writer, daemon=True)
        rotations_before = ledger.rotation_count
        # On Windows the verifier's open handle makes the writer defer rotation; retry at once so it keeps rotating.
        backoff = mock.patch("mellyn.core.audit._ROTATION_RETRY_BACKOFF_SECONDS", 0.0)
        backoff.start()
        self.addCleanup(backoff.stop)
        thread.start()
        invalid: list[str] = []
        verifications = 0
        # Every append rotates, so every verification made while the writer runs overlaps rotations.
        deadline = time.monotonic() + 30.0
        try:
            while time.monotonic() < deadline and (thread.is_alive() or verifications < 3):
                res = verify_ledger_chain_core(path)
                verifications += 1
                if not res.valid:
                    invalid.append(res.reason or "")
        finally:
            stop.set()
            thread.join(timeout=10)
        self.assertEqual(errors, [])
        self.assertEqual(ledger.rotation_count - rotations_before, 40)
        self.assertGreaterEqual(verifications, 3)
        self.assertEqual(invalid, [], f"{len(invalid)}/{verifications} false INVALID: {invalid[:3]}")

    def test_settling_never_hides_tampering(self) -> None:
        path = self._ledger("tampered.jsonl", 7)
        seg1 = segment_path_for(path, 1)
        seg1.write_bytes(seg1.read_bytes().replace(b'"taint_count":0', b'"taint_count":7'))
        started = time.monotonic()
        res = verify_ledger_chain_core(path)
        self.assertFalse(res.valid)
        self.assertLess(time.monotonic() - started, 1.0, "an unchanged, marker-free ledger must not be retried")
        self.assertFalse(verify_ledger_chain_core(path, settle=False).valid)


class TestLedgerIntegrityErrorTypes(unittest.TestCase):
    def test_lease_error_is_an_integrity_error(self) -> None:
        self.assertTrue(issubclass(LedgerWriterLockError, LedgerIntegrityError))


if __name__ == "__main__":
    unittest.main()
