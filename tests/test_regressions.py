import hashlib
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest import mock

from emu_core import CoverageTracker
from input_schema import ControlInput, MmioInput, PulseInput, ShmemWriteInput
from harness_shmem import ShmemHarness
from target_cli import cmd_minimize, execute_input, load_artifact_context, matches_expected
from target_oracles import is_shmem_vread_oob, shmem_vread_slot_index


ROOT = Path(__file__).resolve().parents[1]


class InputSchemaTests(unittest.TestCase):
    def test_mmio_round_trip(self):
        original = MmioInput(selector=0x12, offset=0x1AB, size=4, payload=b"ABCD")
        self.assertEqual(MmioInput.decode(original.encode()), original)

    def test_control_round_trip(self):
        original = ControlInput(ctrl=0x10, arg=b"name,size")
        self.assertEqual(ControlInput.decode(original.encode()), original)

    def test_pulse_round_trip(self):
        original = PulseInput(code=-0x23)
        self.assertEqual(PulseInput.decode(original.encode()), original)

    def test_shmem_write_round_trip(self):
        original = ShmemWriteInput(selector=1, offset=0x44, size=8, payload=b"XYZ")
        decoded = ShmemWriteInput.decode(original.encode())
        self.assertEqual(decoded.selector, original.selector)
        self.assertEqual(decoded.offset, original.offset)
        self.assertEqual(decoded.size, original.size)
        self.assertEqual(decoded.payload, b"XYZ" + (b"\x00" * 5))


class CoverageTrackerTests(unittest.TestCase):
    def test_reset_clears_bitmap_and_prev_loc(self):
        tracker = CoverageTracker(map_size=256)
        tracker.trace_block(0x1000)
        tracker.trace_block(0x1010)

        self.assertNotEqual(sum(tracker.local_map), 0)

        tracker.reset()

        self.assertEqual(sum(tracker.local_map), 0)
        self.assertEqual(tracker.prev_loc, 0)

    def test_same_input_produces_same_fingerprint_after_reset(self):
        tracker = CoverageTracker(map_size=256)

        def fingerprint():
            return hashlib.md5(bytes(tracker.local_map)).hexdigest()

        for pc in (0x1000, 0x1100, 0x1300):
            tracker.trace_block(pc)
        first = fingerprint()

        tracker.reset()
        for pc in (0x1000, 0x1100, 0x1300):
            tracker.trace_block(pc)
        second = fingerprint()

        self.assertEqual(first, second)


class ShmemVreadBoundsTests(unittest.TestCase):
    def test_factory_registers_do_not_index_slots(self):
        for reg in range(0x00, 0x10):
            self.assertIsNone(shmem_vread_slot_index(reg))
            self.assertFalse(is_shmem_vread_oob(reg, slot_count=1))

    def test_first_slot_register_is_in_bounds(self):
        self.assertEqual(shmem_vread_slot_index(0x10), 0)
        self.assertFalse(is_shmem_vread_oob(0x10, slot_count=1))

    def test_first_register_past_slot_array_is_oob(self):
        self.assertTrue(is_shmem_vread_oob(0x11, slot_count=1))

    def test_boundary_tracks_slot_count(self):
        slot_count = 4
        self.assertFalse(is_shmem_vread_oob(0x10 + slot_count - 1, slot_count))
        self.assertTrue(is_shmem_vread_oob(0x10 + slot_count, slot_count))

    def test_zero_slot_count_makes_first_slot_register_oob(self):
        self.assertTrue(is_shmem_vread_oob(0x10, slot_count=0))

    def test_shmem_vread_cookie_0x10_uses_slot_zero(self):
        harness = ShmemHarness(mode="vread")
        harness.setup()

        # selector 0x90 encodes vread cookie 0x10, i.e. slot index 0.
        # offset 0x04 reads ctrl.idx so we can distinguish which slot object
        # was used by vdshmem_vread.
        data = MmioInput(selector=0x90, offset=0x04, size=4, payload=b"\x00").encode()
        harness.run(data)

        self.assertEqual(harness._last_guest_write_count[0], 1)
        self.assertEqual(harness._last_guest_write_data[0], b"\x00\x00\x00\x00")

    def test_shmem_vread_cookie_0x11_is_not_blocked_by_slot_count(self):
        harness = ShmemHarness(mode="vread")
        harness.setup()

        # slot_count=1 in the harness snapshot, so cookie 0x11 is the first
        # logical OOB slot index. The call still reaches guest_cpu_write.
        data = MmioInput(selector=0x91, offset=0x04, size=4, payload=b"\x00").encode()
        harness.run(data)

        self.assertEqual(harness._last_guest_write_count[0], 1)

    def test_shmem_vread_cookie_0x11_uses_conns_slot_one_object(self):
        harness = ShmemHarness(mode="vread")
        harness.setup()

        # The harness seeds conns[1] with a second fake client whose hsp->idx=7,
        # while logical slot_count remains 1. Returning idx=7 proves the vread
        # path dereferenced conns[1] rather than rejecting the OOB cookie.
        data = MmioInput(selector=0x91, offset=0x04, size=4, payload=b"\x00").encode()
        harness.run(data)

        self.assertEqual(harness._last_guest_write_data[0], b"\x07\x00\x00\x00")


class TargetCliTests(unittest.TestCase):
    def test_matches_expected_for_finding_crash_and_ok(self):
        finding_result = {
            "ok": False,
            "exception_type": "OracleFinding",
            "message": "oracle: demo",
            "finding": {"kind": "oracle", "title": "demo finding", "detail": "detail"},
        }
        crash_result = {
            "ok": False,
            "exception_type": "ValueError",
            "message": "boom",
            "finding": None,
        }
        ok_result = {
            "ok": True,
            "exception_type": None,
            "message": "",
            "finding": None,
        }

        self.assertTrue(matches_expected(finding_result, None, kind="finding"))
        self.assertTrue(matches_expected(crash_result, None, kind="crash"))
        self.assertTrue(matches_expected(ok_result, None, kind="ok"))
        self.assertTrue(
            matches_expected(
                finding_result,
                {"artifact_kind": "finding", "finding": {"title": "demo finding"}},
                kind=None,
            )
        )
        self.assertTrue(
            matches_expected(
                crash_result,
                {"artifact_kind": "crash", "exception_type": "ValueError"},
                kind=None,
            )
        )
        self.assertFalse(
            matches_expected(
                finding_result,
                {"artifact_kind": "finding", "finding": {"title": "other"}},
                kind=None,
            )
        )

    def test_load_artifact_context_prefers_artifact_name_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            artifact = tmp / "seed.min"
            artifact.write_bytes(b"abc")
            manifest = tmp / "seed.min.json"
            manifest.write_text('{"input_path": "%s", "target": "shmem", "mode": "full"}' % artifact)

            loaded_manifest, input_path = load_artifact_context(artifact)

            self.assertEqual(input_path, artifact)
            self.assertEqual(loaded_manifest["target"], "shmem")
            self.assertEqual(loaded_manifest["mode"], "full")

    def test_cmd_minimize_writes_manifest_next_to_minimized_artifact(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            artifact = tmp / "seed.bin"
            artifact.write_bytes(b"ABCDEFGH")
            output = tmp / "seed.min"
            args = Namespace(
                artifact=str(artifact),
                target="shmem",
                mode="full",
                output=str(output),
                kind="finding",
            )

            finding_result = {
                "ok": False,
                "exception_type": "OracleFinding",
                "message": "oracle: BUG-1",
                "finding": {
                    "kind": "oracle",
                    "title": "BUG-1 ASLR leak",
                    "detail": "heap ptr leaked",
                },
            }

            with mock.patch("target_cli.execute_input", return_value=finding_result), mock.patch(
                "target_cli.minimize_bytes", return_value=b"ABCDE"
            ):
                rc = cmd_minimize(args)

            self.assertEqual(rc, 0)
            self.assertEqual(output.read_bytes(), b"ABCDE")
            manifest_path = tmp / "seed.min.json"
            self.assertTrue(manifest_path.is_file())
            self.assertFalse((tmp / "seed.json").exists())
            manifest, input_path = load_artifact_context(output)
            self.assertEqual(input_path, output)
            self.assertEqual(manifest["input_path"], str(output))
            self.assertEqual(manifest["artifact_kind"], "finding")
            self.assertEqual(manifest["finding"]["title"], "BUG-1 ASLR leak")

    def test_vioblk_ctrl_setup_replays_as_finding(self):
        data = (ROOT / "corpus_vioblk" / "ctrl_setup").read_bytes()

        result = execute_input("vioblk", "full", data)

        self.assertFalse(result["ok"])
        self.assertEqual(result["exception_type"], "OracleFinding")
        self.assertIsNotNone(result["finding"])
        self.assertEqual(result["finding"]["kind"], "oracle")
        self.assertEqual(result["finding"]["title"], "vioblk qvm_outff failure")


if __name__ == "__main__":
    unittest.main()
