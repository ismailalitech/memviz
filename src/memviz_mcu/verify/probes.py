"""Debug-probe backends for `memviz verify`.

All backends expose the same small interface. Only `program()` writes to the
target, and only inside the explicit address range it is given.
"""
from __future__ import annotations

import time


class ProbeError(RuntimeError):
    pass


class Probe:
    name = "probe"
    description = ""

    def read(self, addr: int, n: int) -> bytes: ...
    def read32(self, addr: int) -> int:
        return int.from_bytes(self.read(addr, 4), "little")
    def reg(self, name: str) -> int: ...
    def reset_halt(self): ...
    def set_bp(self, addr: int): ...
    def clear_bp(self, addr: int): ...
    def run_until_halt(self, timeout: float) -> int | None:
        """Resume; return the PC when a breakpoint halts the core, or None on timeout (core halted again)."""
    def program(self, addr: int, data: bytes, lo: int, hi: int): ...
    def resume(self): ...
    def close(self): ...


# --------------------------------------------------------------------------- pyOCD

class PyOCDProbe(Probe):
    """Real hardware through pyOCD (pip-installable, no sudo; ST-LINK and CMSIS-DAP)."""

    def __init__(self, target: str, unique_id: str | None = None, frequency: int = 4_000_000):
        try:
            from pyocd.core.helpers import ConnectHelper
            from pyocd.core.target import Target
        except ImportError as e:  # pragma: no cover
            raise ProbeError("pyOCD is not installed: pip install 'memviz-mcu[verify]'") from e
        self.Target = Target
        opts = {"frequency": frequency, "connect_mode": "halt", "chip_erase": "sector", "smart_flash": True,
                "resume_on_disconnect": False}
        self.session = ConnectHelper.session_with_chosen_probe(blocking=False, return_first=False,
                                                               unique_id=unique_id, target_override=target,
                                                               options=opts)
        if self.session is None:
            raise ProbeError("no debug probe found (or more than one: pass --probe-uid)")
        self.session.open()
        self.target = self.session.board.target
        probe = self.session.probe
        self.name = f"pyocd {self._ver()} / {probe.product_name}"      # no serial number: reports get published
        self._bps: set[int] = set()

    @staticmethod
    def _ver():
        try:
            import pyocd
            return pyocd.__version__
        except Exception:
            return "?"

    def read(self, addr, n):
        return bytes(self.target.read_memory_block8(addr, n))

    def reg(self, name):
        return self.target.read_core_register(name)

    def reset_halt(self):
        for a in list(self._bps):
            self.clear_bp(a)
        self.target.reset_and_halt()

    def set_bp(self, addr):
        if not self.target.set_breakpoint(addr & ~1, self.Target.BreakpointType.HW):
            raise ProbeError(f"could not set a hardware breakpoint at 0x{addr:08x}")
        self._bps.add(addr & ~1)

    def clear_bp(self, addr):
        self.target.remove_breakpoint(addr & ~1)
        self._bps.discard(addr & ~1)

    def run_until_halt(self, timeout):
        self.target.resume()
        end = time.time() + timeout
        while time.time() < end:
            if self.target.get_state() == self.Target.State.HALTED:
                return self.target.read_core_register("pc")
            time.sleep(0.01)
        self.target.halt()
        return None

    def program(self, addr, data, lo, hi):
        if not (lo <= addr and addr + len(data) <= hi):
            raise ProbeError(f"refusing to program 0x{addr:08x}+{len(data)}: outside 0x{lo:08x}..0x{hi:08x}")
        from pyocd.flash.file_programmer import FileProgrammer
        import io
        FileProgrammer(self.session, chip_erase="sector", smart_flash=True, keep_unwritten=True,
                       no_reset=True).program(
            io.BytesIO(data), file_format="bin", base_address=addr)

    def resume(self):
        self.target.resume()

    def close(self):
        try:
            self.session.close()
        except Exception:
            pass


# --------------------------------------------------------------------------- simulator

class SimProbe(Probe):
    """Instruction-level Cortex-M emulation (unicorn) for tests and dry runs without hardware.
    RAM starts filled with 0xA5 so that the .bss clear is really observed."""

    CPUS = {"cortex-m0": "UC_CPU_ARM_CORTEX_M0", "cortex-m3": "UC_CPU_ARM_CORTEX_M3",
            "cortex-m4": "UC_CPU_ARM_CORTEX_M4", "cortex-m7": "UC_CPU_ARM_CORTEX_M7",
            "cortex-m33": "UC_CPU_ARM_CORTEX_M33"}

    def __init__(self, cpu: str, regions: list[tuple[int, int]]):
        try:
            import unicorn
            from unicorn import arm_const
        except ImportError as e:  # pragma: no cover
            raise ProbeError("the simulator needs the unicorn package: pip install unicorn") from e
        self.uc_mod, self.ac = unicorn, arm_const
        self.cpu = cpu
        self.regions = regions
        self.flash = {}
        self._bps: set[int] = set()
        self.name = f"unicorn {unicorn.__version__} ({cpu} simulation)"
        self._new()

    def _new(self):
        u, ac = self.uc_mod, self.ac
        self.mu = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB | u.UC_MODE_MCLASS)
        try:
            self.mu.ctl_set_cpu_model(getattr(ac, self.CPUS.get(self.cpu, "UC_CPU_ARM_CORTEX_M4")))
        except Exception:
            pass
        for i, (lo, size) in enumerate(self.regions):
            size = (size + 0xFFF) & ~0xFFF
            self.mu.mem_map(lo, size)
            if i > 0:
                self.mu.mem_write(lo, b"\xA5" * size)
        for a, d in self.flash.items():
            self.mu.mem_write(a, d)
        self.hit = None
        self.skip_once = None
        self.mu.hook_add(u.UC_HOOK_CODE, self._hook)

    def _hook(self, mu, address, size, user):
        if address in self._bps:
            if self.skip_once == address:
                self.skip_once = None
                return
            self.hit = address
            mu.emu_stop()

    def read(self, addr, n):
        return bytes(self.mu.mem_read(addr, n))

    def reg(self, name):
        ac = self.ac
        r = {"sp": ac.UC_ARM_REG_SP, "lr": ac.UC_ARM_REG_LR, "pc": ac.UC_ARM_REG_PC}.get(name)
        if r is None:
            r = getattr(ac, f"UC_ARM_REG_{name.upper()}")
        return self.mu.reg_read(r)

    def reset_halt(self):
        self._bps.clear()
        self._new()
        base = self.regions[0][0]
        sp = self.read32(base)
        pc = self.read32(base + 4)
        self.mu.reg_write(self.ac.UC_ARM_REG_SP, sp)
        self.mu.reg_write(self.ac.UC_ARM_REG_PC, pc & ~1)
        self.pc = pc & ~1

    def set_bp(self, addr):
        self._bps.add(addr & ~1)

    def clear_bp(self, addr):
        self._bps.discard(addr & ~1)

    def run_until_halt(self, timeout):
        self.hit = None
        pc = self.mu.reg_read(self.ac.UC_ARM_REG_PC)
        if pc in self._bps:
            self.skip_once = pc
        try:
            self.mu.emu_start(pc | 1, 0xFFFFFFFF, timeout=int(timeout * 1e6), count=2_000_000)
        except self.uc_mod.UcError as e:
            raise ProbeError(f"simulation fault at pc=0x{self.mu.reg_read(self.ac.UC_ARM_REG_PC):08x}: {e}")
        return self.hit

    def program(self, addr, data, lo, hi):
        if not (lo <= addr and addr + len(data) <= hi):
            raise ProbeError(f"refusing to program 0x{addr:08x}+{len(data)}: outside 0x{lo:08x}..0x{hi:08x}")
        self.flash[addr] = bytes(data)
        self.mu.mem_write(addr, bytes(data))

    def resume(self):
        pass

    def close(self):
        pass
