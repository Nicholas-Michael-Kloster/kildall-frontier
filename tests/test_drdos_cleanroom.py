"""Unit, invariant, and clean-room copyright-firewall tests for drdos_cleanroom."""

from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from drdos_cleanroom import (
    CONSTITUTIONAL_INVARIANTS,
    AccessLevel,
    AmbientPdAclV1,
    CapabilityAclV2,
    CpuExecMode,
    CritDecision,
    DeblockingCache,
    DrNetRedirector,
    Emm386V86Monitor,
    PcModeKernel,
    RomImageSpec,
    RomSplitLoader,
    decode_zero_run_bounded,
    encode_zero_run,
)
from drdos_cleanroom.emm386_v86 import RESET_VECTOR_LINEAR


class TestDrDosCleanroom(unittest.TestCase):
    def test_constitutional_invariants_preserved(self) -> None:
        self.assertTrue(CONSTITUTIONAL_INVARIANTS["advisory_only"])
        self.assertFalse(CONSTITUTIONAL_INVARIANTS["clinical_action_authorized"])
        self.assertFalse(CONSTITUTIONAL_INVARIANTS["cure_claim"])
        self.assertTrue(CONSTITUTIONAL_INVARIANTS["wet_lab_validation_required"])
        self.assertFalse(CONSTITUTIONAL_INVARIANTS["sentience_claimed"])
        self.assertFalse(CONSTITUTIONAL_INVARIANTS["zoe_clone_claimed"])
        self.assertFalse(CONSTITUTIONAL_INVARIANTS["l5_agi_qualified"])

    def test_pcmode_handle_and_lock_conservation_and_reentrancy_guard(self) -> None:
        kern = PcModeKernel(open_max=8, lock_max=8)
        p1 = kern.spawn_process()
        p2 = kern.spawn_process(parent_pid=p1)
        h1 = kern.open_file(p1, "A:\\DATA.BIN", mode="rw")
        h2 = kern.open_file(p2, "A:\\DATA.BIN", mode="rw", create=False)
        kern.write_file(p1, h1, b"KILDALL-CLEANROOM")
        lk = kern.lock_range(p1, h1, 0, 8)
        with self.assertRaises(PermissionError):
            kern.write_file(p2, h2, b"CONFLICT")
        self.assertEqual(kern.read_file(p2, h2, 7, offset=0), b"KILDALL")

        # Reclaiming process p1 atomically frees handles and locks (zero dangling locks)
        reclaimed = kern.exit_process(p1)
        self.assertEqual(reclaimed, {"reclaimed_handles": 1, "reclaimed_locks": 1})
        self.assertEqual(kern.active_lock_count, 0)
        self.assertEqual(kern.allocated_handle_count + kern.free_handle_count, 8)
        self.assertTrue(kern.wrapper.observers["I_handle_conservation"].ok)
        self.assertTrue(kern.wrapper.observers["I_no_dangling_lock"].ok)

        # Now p2 can write cleanly
        kern.write_file(p2, h2, b"UPDATED")
        kern.close_file(p2, h2)
        self.assertEqual(kern.allocated_handle_count, 0)

        # Re-entrant open while InDOS > 0 triggers WatchingGuard preemption
        kern.begin_indos_section()
        with self.assertRaises(RuntimeError):
            kern.open_file(p2, "A:\\REENT.BIN")
        self.assertTrue(kern.guard.preempted)
        kern.end_indos_section()
        self.assertTrue(kern.fdr.verify_chain()[0])

    def test_deblock_cache_writeback_barrier_and_fastopen_btree(self) -> None:
        cache = DeblockingCache(total_sectors=64, sector_size=512, record_size=128, cache_capacity=2)
        rec0 = b"A" * 128
        rec1 = b"B" * 128
        rec8 = b"C" * 128
        rec12 = b"D" * 128
        cache.write_record(0, rec0)
        cache.write_record(1, rec1)   # same sector LBA 0 -> hit
        cache.write_record(4, rec8)   # LBA 1
        # Writing LBA 2 evicts dirty LBA 0 -> must flush LBA 0 to backing store first
        cache.write_record(8, rec12)
        self.assertEqual(cache.stats["evictions"], 1)
        self.assertGreaterEqual(cache.stats["flushes"], 1)
        backing0 = cache.read_backing_sector(0)
        self.assertEqual(backing0[:128], rec0)
        self.assertEqual(backing0[128:256], rec1)
        self.assertEqual(cache.read_record(0), rec0)
        self.assertEqual(cache.read_record(8), rec12)
        self.assertTrue(cache.wrapper.observers["I_no_dirty_evict"].ok)
        self.assertTrue(cache.wrapper.observers["I_buffer_bound"].ok)

        # FASTOPEN B-Tree lookup and invalidation
        self.assertTrue(cache.fastopen_register("C:\\DRDOS\\COMMAND.COM", 24))
        self.assertEqual(cache.fastopen_lookup("c:\\drdos\\command.com"), 24)
        self.assertTrue(cache.fastopen_invalidate("C:\\DRDOS\\COMMAND.COM"))
        self.assertIsNone(cache.fastopen_lookup("C:\\DRDOS\\COMMAND.COM"))

    def test_emm386_dynamic_mode_switch_injectivity_and_dr0_reboot_trap(self) -> None:
        mon = Emm386V86Monitor(total_ems_pages=16, page_frame_seg=0xD000, dynamic_mode_switch=True)
        # Idle -> native Real Mode (matches empirical QEMU EMM386 v1.1 behavior)
        self.assertEqual(mon.mode, CpuExecMode.REAL_MODE)
        self.assertFalse(mon.cr0_pe)
        self.assertFalse(mon.eflags_vm)

        h = mon.allocate_handle(4)
        f0 = mon.map_page(h, 0, 0)
        self.assertEqual(mon.mode, CpuExecMode.V86_PAGED)
        self.assertTrue(mon.cr0_pe and mon.cr0_pg and mon.eflags_vm)
        self.assertEqual(mon.dr0_watch_addr, RESET_VECTOR_LINEAR)

        # Reject aliasing the same physical frame into two window slots
        with self.assertRaises(ValueError):
            mon.map_page(h, 0, 1)

        mon.write_window_bytes(0xD0000 + 32, b"EMS-PAGE0")
        self.assertEqual(mon.read_window_bytes(0xD0000 + 32, 9), b"EMS-PAGE0")
        self.assertEqual(mon.translate_linear(0xD0000 + 32), (f0, 32))

        # Sensitive instruction emulation
        self.assertEqual(mon.handle_v86_trap("CLI"), "EMULATED_VIF_CLEAR")
        self.assertFalse(mon.v86_vif)
        self.assertEqual(mon.handle_v86_trap("STI"), "EMULATED_VIF_SET")
        self.assertTrue(mon.v86_vif)

        # DR0 trap on jmpf FFFF:0 cleanly returns to Real Mode before reboot
        self.assertEqual(mon.handle_v86_trap("JMPF", RESET_VECTOR_LINEAR), "RESET_REAL_BEFORE_REBOOT")
        self.assertEqual(mon.mode, CpuExecMode.REAL_MODE)
        self.assertFalse(mon.cr0_pe)

        # Illegal privilege escalation triggers WatchingGuard preemption
        mon.map_page(h, 1, 0)
        self.assertEqual(mon.handle_v86_trap("MOV_CR0"), "PREEMPTED_RING0_SAFE_HALT")
        self.assertEqual(mon.mode, CpuExecMode.SAFE_HALT)
        self.assertTrue(mon.guard.preempted)
        self.assertTrue(mon.fdr.verify_chain()[0])

    def test_password_acl_v1_confused_deputy_vs_v2_attenuated_capability(self) -> None:
        # v1 counterexample: untrusted child inherits ambient parent plaintext password
        v1 = AmbientPdAclV1()
        v1.protect_path("C:\\SECRET\\LEDGER.DAT", "TOPSEC", AccessLevel.READ)
        v1.register_process(pid=10, parent_pid=None, default_password="TOPSEC")
        v1.register_process(pid=11, parent_pid=10, default_password=None)
        # Child (PID 11) implicitly gains DELETE authority without explicit grant!
        self.assertTrue(v1.check_access(11, "C:\\SECRET\\LEDGER.DAT", AccessLevel.DELETE))

        # v2 hardened model: explicit attenuated HMAC-SHA384 capabilities
        v2 = CapabilityAclV2()
        v2.protect_path("C:\\SECRET\\LEDGER.DAT", AccessLevel.READ)
        parent_tok = v2.mint_root_capability(10, "C:\\SECRET\\", AccessLevel.DELETE)
        child_tok = v2.attenuate(parent_tok, 11, "C:\\SECRET\\LEDGER.DAT", AccessLevel.READ)

        # Child can READ but cannot WRITE or DELETE, and cannot escalate or escape prefix
        self.assertTrue(v2.check_access(11, "C:\\SECRET\\LEDGER.DAT", AccessLevel.READ, child_tok))
        self.assertFalse(v2.check_access(11, "C:\\SECRET\\LEDGER.DAT", AccessLevel.DELETE, child_tok))
        self.assertFalse(v2.check_access(11, "C:\\SECRET\\LEDGER.DAT", AccessLevel.READ, None))
        with self.assertRaises(PermissionError):
            v2.attenuate(child_tok, 12, "C:\\SECRET\\LEDGER.DAT", AccessLevel.WRITE)
        with self.assertRaises(PermissionError):
            v2.attenuate(parent_tok, 12, "C:\\OTHER\\", AccessLevel.READ)
        v2.revoke(child_tok)
        self.assertFalse(v2.check_access(11, "C:\\SECRET\\LEDGER.DAT", AccessLevel.READ, child_tok))

    def test_drnet_redirector_and_crit_arbitration(self) -> None:
        net = DrNetRedirector(max_retries=2)
        net.mount_local(0, "FLOPPY_A")
        net.mount_network(4, "\\\\SERVER\\VOL1")
        self.assertTrue(net.drive_exists(0))
        self.assertTrue(net.drive_exists(4))
        self.assertFalse(net.drive_exists(5))
        with self.assertRaises(ValueError):
            net.mount_network(0, "\\\\CONFLICT")

        self.assertEqual(net.arbitrate_critical_error(4, transient=True), CritDecision.RETRY)
        self.assertEqual(net.arbitrate_critical_error(4, transient=True), CritDecision.RETRY)
        self.assertEqual(net.arbitrate_critical_error(4, transient=True, allow_fail=True), CritDecision.FAIL)

        # Advisory Kloster metacog gate on ambiguous vs sharp fault diagnosis
        v_ambig = net.triage_fault_distribution([0.45, 0.45, 0.10], tau=0.15)
        self.assertEqual(v_ambig.decision, "GATHER_MORE")
        v_sharp = net.triage_fault_distribution([0.92, 0.05, 0.03], tau=0.15)
        self.assertEqual(v_sharp.decision, "ANSWER")

    def test_rom_split_loader_and_bounded_zero_run_codec(self) -> None:
        raw_data = b"HEADER" + (b"\x00" * 1024) + b"TAIL_DATA" + (b"\x00" * 512)
        comp = encode_zero_run(raw_data, min_zero_run=3)
        self.assertLess(len(comp), 40)
        self.assertEqual(decode_zero_run_bounded(comp, len(raw_data)), raw_data)

        # Malicious oversized zero run exceeding declared cap is rejected immediately
        bomb = struct.pack("<HH", 0x8000 | 4096, 0x0000)
        with self.assertRaises(OverflowError):
            decode_zero_run_bounded(bomb, 512)

        loader = RomSplitLoader(ram_base_seg=0x0070, ram_top_seg=0xA000)
        spec = RomImageSpec(code_bytes=b"\x90" * 4096, compressed_data=comp, declared_data_bytes=len(raw_data))
        rom_state = loader.load(spec, rom_xip=True, override_boot_disk=False)
        self.assertEqual(rom_state.boot_source, "ROM_XIP")
        self.assertEqual(rom_state.code_segment, 0xE000)
        self.assertEqual(rom_state.data_segment, 0x0070)
        self.assertTrue(rom_state.code_immutable)

        disk_state = loader.load(spec, rom_xip=True, override_boot_disk=True)
        self.assertEqual(disk_state.boot_source, "DISK_RAM")
        self.assertEqual(disk_state.code_segment, 0x0070)
        self.assertEqual(disk_state.data_segment, 0x0070 + 256)
        self.assertFalse(disk_state.code_immutable)

    def test_zero_proprietary_dri_contamination(self) -> None:
        """Automated clean-room copyright firewall and hygiene audit."""
        forbidden_markers = [
            "proprietary to Digital Research",
            "Unauthorized copying, adaption, distribution",
            "Digital Research Licence Agreement",
            "1146-XXXX-654321",
            "\u2014",  # zero U+2014 em dashes
        ]
        scan_dirs = [ROOT / "src" / "drdos_cleanroom", ROOT / "tests" / "test_drdos_cleanroom.py"]
        paper_dir = ROOT / "papers" / "drdos-341-architecture"
        if paper_dir.exists():
            scan_dirs.append(paper_dir)

        files_checked = 0
        for item in scan_dirs:
            targets = [item] if item.is_file() else [p for p in item.rglob("*") if p.is_file() and p.suffix in {".py", ".tex", ".md"}]
            for path in targets:
                if path.name == "test_drdos_cleanroom.py":
                    continue
                text = path.read_text(encoding="utf-8")
                files_checked += 1
                for marker in forbidden_markers:
                    self.assertNotIn(marker, text, f"Forbidden marker {marker!r} found in {path}")
        self.assertGreaterEqual(files_checked, 7)


if __name__ == "__main__":
    unittest.main()
