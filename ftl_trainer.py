#!/usr/bin/env python3
"""Minimal live memory trainer for FTL: Advanced Edition 1.6.12 (Linux FTL.amd64).

Reads/writes exact verified fields via /proc/<pid>/mem without injecting code,
restarting the game, or sending signals. All offsets and signatures were verified
directly from FTL.amd64 (BuildID 47a4e60d29a116c2ffd02bbdc6f8fed2503baebb).
"""

import argparse
import os
import struct
import sys
from dataclasses import dataclass
from typing import List, Optional, Tuple

# Non-PIE vtable pointers (_ZTV... + 0x10) from FTL.amd64 1.6.12
VTABLE_CAPP = 0x769C10
VTABLE_COMPLETE_SHIP = 0x769DF0
VTABLE_SHIP_MANAGER = 0x774D30
VTABLE_WEAPON_SYSTEM = 0x786F50
VTABLE_DRONE_SYSTEM = 0x784F10

# Instruction signatures from FTL.amd64 1.6.12 to guarantee binary compatibility
CODE_SIGNATURES: List[Tuple[int, str, bytes]] = [
    (
        0x4BB590,
        "ShipManager::GetMissileCount",
        bytes.fromhex("488b875806000083780cff7413488b87"),
    ),
    (
        0x4BABD0,
        "ShipManager::GetDroneCount",
        bytes.fromhex("488b8758060000837810ff7413488b87"),
    ),
    (
        0x4A15D0,
        "Ship::DamageHull",
        bytes.fromhex("85f67e248b57708b4f7489f039f20f4e"),
    ),
]

# Struct offsets verified from DWARF + disassembly of FTL.amd64 1.6.12
OFF_CAPP_RUNNING = 0x08
OFF_CAPP_WORLD = 0x18

OFF_WORLD_PLAYER_SHIP = 0x00
OFF_WORLD_STARTED_GAME = 0x1528

OFF_COMPLETE_SHIP_MANAGER = 0x10

OFF_SM_SHIP_ID = 0x08
OFF_SM_WEAPON_SYSTEM = 0x88
OFF_SM_DRONE_SYSTEM = 0x90
OFF_SM_HULL = 0x188       # ship.hullIntegrity.first (int32)
OFF_SM_MAX_HULL = 0x18C   # ship.hullIntegrity.second (int32)
OFF_SM_FUEL = 0x610       # fuel_count (int32)
OFF_SM_DESTROYED = 0x615  # bDestroyed (bool)
OFF_SM_SYSKEY_START = 0x658  # std::vector<int> _M_start
OFF_SM_SYSKEY_END = 0x660    # std::vector<int> _M_finish
OFF_SM_SCRAP = 0x670      # currentScrap (int32)
OFF_SM_BLUEPRINT = 0x758  # myBlueprint.blueprintName (old-ABI COW std::string)
OFF_SM_SHIP_NAME = 0x760  # myBlueprint.name.data (old-ABI COW std::string)
OFF_SM_TEMP_DRONES = 0x8F0    # used when systemKey[4] == -1
OFF_SM_TEMP_MISSILES = 0x8F4  # used when systemKey[3] == -1

OFF_WEAPON_SYS_MISSILES = 0x288  # WeaponSystem::missile_count (int32)
OFF_DRONE_SYS_DRONES = 0x260     # DroneSystem::drone_count (int32)

SYSKEY_WEAPONS_IDX = 3
SYSKEY_DRONES_IDX = 4

MAX_SANE_RESOURCE = 100000
MAX_SANE_HULL = 100
SCAN_CHUNK = 1024 * 1024


class TrainerError(RuntimeError):
    pass


@dataclass
class MemRegion:
    start: int
    end: int
    perms: str
    path: str

    @property
    def readable(self) -> bool:
        return "r" in self.perms


@dataclass
class ShipState:
    pid: int
    capp_addr: int
    world_addr: int
    ship_mgr_addr: int
    blueprint: str
    ship_name: str
    hull: int
    max_hull: int
    fuel: int
    missiles: int
    missiles_addr: int
    missiles_source: str
    drones: int
    drones_addr: int
    drones_source: str
    scrap: int
    destroyed: bool


def parse_maps(pid: int) -> List[MemRegion]:
    regions: List[MemRegion] = []
    with open(f"/proc/{pid}/maps", "r", encoding="utf-8") as f:
        for line in f:
            parts = line.strip().split(None, 5)
            addr_range, perms = parts[0], parts[1]
            path = parts[5] if len(parts) > 5 else ""
            start_s, end_s = addr_range.split("-", 1)
            regions.append(MemRegion(int(start_s, 16), int(end_s, 16), perms, path))
    return regions


def find_ftl_pids() -> List[int]:
    pids: List[int] = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        matched = False
        try:
            exe = os.path.realpath(f"/proc/{pid}/exe")
            matched = os.path.basename(exe) == "FTL.amd64"
        except OSError:
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    argv0 = f.read().split(b"\x00", 1)[0]
                matched = argv0.endswith(b"/FTL.amd64") or argv0 == b"FTL.amd64"
            except OSError:
                continue
        if matched:
            pids.append(pid)
    return sorted(pids)


class ProcMem:
    def __init__(self, pid: int, write: bool = False) -> None:
        self.pid = pid
        flags = os.O_RDWR if write else os.O_RDONLY
        self.fd = os.open(f"/proc/{pid}/mem", flags)
        self.regions = parse_maps(pid)

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def __enter__(self) -> "ProcMem":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def is_readable(self, addr: int, size: int) -> bool:
        if addr <= 0 or size <= 0:
            return False
        end = addr + size
        for r in self.regions:
            if r.readable and r.start <= addr and end <= r.end:
                return True
        return False

    def read(self, addr: int, size: int) -> bytes:
        data = os.pread(self.fd, size, addr)
        if len(data) != size:
            raise TrainerError(f"Short read at 0x{addr:x} ({len(data)}/{size} bytes)")
        return data

    def write(self, addr: int, data: bytes) -> None:
        written = os.pwrite(self.fd, data, addr)
        if written != len(data):
            raise TrainerError(f"Short write at 0x{addr:x} ({written}/{len(data)} bytes)")

    def u8(self, addr: int) -> int:
        return self.read(addr, 1)[0]

    def i32(self, addr: int) -> int:
        return struct.unpack("<i", self.read(addr, 4))[0]

    def u64(self, addr: int) -> int:
        return struct.unpack("<Q", self.read(addr, 8))[0]

    def write_i32_verified(self, addr: int, value: int) -> None:
        self.write(addr, struct.pack("<i", value))
        actual = self.i32(addr)
        if actual != value:
            raise TrainerError(
                f"Write verification failed at 0x{addr:x}: expected {value}, read {actual}"
            )

    def read_cow_string(self, addr: int) -> str:
        """Read GCC pre-C++11 COW std::string (_M_p pointer at addr)."""
        if not self.is_readable(addr, 8):
            return ""
        data_ptr = self.u64(addr)
        if not self.is_readable(data_ptr - 24, 24):
            return ""
        length = struct.unpack("<Q", self.read(data_ptr - 24, 8))[0]
        if length > 256 or not self.is_readable(data_ptr, length):
            return ""
        return self.read(data_ptr, length).decode("utf-8", errors="replace")


def verify_signatures(mem: ProcMem) -> None:
    for addr, name, expected in CODE_SIGNATURES:
        if not mem.is_readable(addr, len(expected)):
            raise TrainerError(
                f"Expected code region for {name} (0x{addr:x}) is not readable; wrong binary?"
            )
        actual = mem.read(addr, len(expected))
        if actual != expected:
            raise TrainerError(
                f"Binary signature mismatch at {name} (0x{addr:x}). "
                f"Expected {expected.hex()}, got {actual.hex()}. Refusing to touch memory."
            )


def try_resolve_capp(mem: ProcMem, capp_addr: int) -> Optional[ShipState]:
    if not mem.is_readable(capp_addr, 0x20):
        return None
    if mem.u64(capp_addr) != VTABLE_CAPP:
        return None
    if mem.u8(capp_addr + OFF_CAPP_RUNNING) != 1:
        return None

    world_addr = mem.u64(capp_addr + OFF_CAPP_WORLD)
    if not mem.is_readable(world_addr, OFF_WORLD_STARTED_GAME + 1):
        return None
    if mem.u8(world_addr + OFF_WORLD_STARTED_GAME) != 1:
        return None

    player_ship = mem.u64(world_addr + OFF_WORLD_PLAYER_SHIP)
    if not mem.is_readable(player_ship, 0x20):
        return None
    if mem.u64(player_ship) != VTABLE_COMPLETE_SHIP:
        return None

    ship_mgr = mem.u64(player_ship + OFF_COMPLETE_SHIP_MANAGER)
    if not mem.is_readable(ship_mgr, OFF_SM_TEMP_MISSILES + 4):
        return None
    if mem.u64(ship_mgr) != VTABLE_SHIP_MANAGER:
        return None
    if mem.i32(ship_mgr + OFF_SM_SHIP_ID) != 0:
        return None

    destroyed_byte = mem.u8(ship_mgr + OFF_SM_DESTROYED)
    if destroyed_byte not in (0, 1):
        return None

    hull = mem.i32(ship_mgr + OFF_SM_HULL)
    max_hull = mem.i32(ship_mgr + OFF_SM_MAX_HULL)
    if not (1 <= max_hull <= MAX_SANE_HULL and 0 <= hull <= max_hull):
        return None

    fuel = mem.i32(ship_mgr + OFF_SM_FUEL)
    scrap = mem.i32(ship_mgr + OFF_SM_SCRAP)
    if not (0 <= fuel <= MAX_SANE_RESOURCE and 0 <= scrap <= MAX_SANE_RESOURCE):
        return None

    syskey_start = mem.u64(ship_mgr + OFF_SM_SYSKEY_START)
    syskey_end = mem.u64(ship_mgr + OFF_SM_SYSKEY_END)
    syskey_bytes = syskey_end - syskey_start
    if syskey_bytes < 20 or syskey_bytes > 4096 or syskey_bytes % 4 != 0:
        return None
    if not mem.is_readable(syskey_start, 20):
        return None

    sys_keys = struct.unpack("<5i", mem.read(syskey_start, 20))

    if sys_keys[SYSKEY_WEAPONS_IDX] != -1:
        ws_ptr = mem.u64(ship_mgr + OFF_SM_WEAPON_SYSTEM)
        if not mem.is_readable(ws_ptr, OFF_WEAPON_SYS_MISSILES + 4):
            return None
        if mem.u64(ws_ptr) != VTABLE_WEAPON_SYSTEM:
            return None
        missiles_addr = ws_ptr + OFF_WEAPON_SYS_MISSILES
        missiles_source = "WeaponSystem"
    else:
        missiles_addr = ship_mgr + OFF_SM_TEMP_MISSILES
        missiles_source = "tempMissileCount"

    if sys_keys[SYSKEY_DRONES_IDX] != -1:
        ds_ptr = mem.u64(ship_mgr + OFF_SM_DRONE_SYSTEM)
        if not mem.is_readable(ds_ptr, OFF_DRONE_SYS_DRONES + 4):
            return None
        if mem.u64(ds_ptr) != VTABLE_DRONE_SYSTEM:
            return None
        drones_addr = ds_ptr + OFF_DRONE_SYS_DRONES
        drones_source = "DroneSystem"
    else:
        drones_addr = ship_mgr + OFF_SM_TEMP_DRONES
        drones_source = "tempDroneCount"

    missiles = mem.i32(missiles_addr)
    drones = mem.i32(drones_addr)
    if not (0 <= missiles <= MAX_SANE_RESOURCE and 0 <= drones <= MAX_SANE_RESOURCE):
        return None

    return ShipState(
        pid=mem.pid,
        capp_addr=capp_addr,
        world_addr=world_addr,
        ship_mgr_addr=ship_mgr,
        blueprint=mem.read_cow_string(ship_mgr + OFF_SM_BLUEPRINT),
        ship_name=mem.read_cow_string(ship_mgr + OFF_SM_SHIP_NAME),
        hull=hull,
        max_hull=max_hull,
        fuel=fuel,
        missiles=missiles,
        missiles_addr=missiles_addr,
        missiles_source=missiles_source,
        drones=drones,
        drones_addr=drones_addr,
        drones_source=drones_source,
        scrap=scrap,
        destroyed=bool(destroyed_byte),
    )


def scan_regions_for_capp(mem: ProcMem, regions: List[MemRegion]) -> List[ShipState]:
    needle = struct.pack("<Q", VTABLE_CAPP)
    found: dict[int, ShipState] = {}

    for region in regions:
        addr = region.start
        while addr < region.end:
            chunk_size = min(SCAN_CHUNK, region.end - addr)
            try:
                data = mem.read(addr, chunk_size)
            except TrainerError:
                break
            pos = 0
            while True:
                idx = data.find(needle, pos)
                if idx == -1:
                    break
                cand = addr + idx
                if cand % 8 == 0:
                    state = try_resolve_capp(mem, cand)
                    if state is not None:
                        found[state.ship_mgr_addr] = state
                pos = idx + 1
            if addr + chunk_size >= region.end:
                break
            # Overlap by 7 bytes in case the vtable pointer straddles a chunk boundary
            addr += max(1, chunk_size - 7)

    return list(found.values())


def locate_player_ship(mem: ProcMem) -> ShipState:
    verify_signatures(mem)

    rw_regions = [r for r in mem.regions if r.readable and "w" in r.perms]
    stack_regions = [r for r in rw_regions if r.path == "[stack]"]
    heap_regions = [r for r in rw_regions if r.path == "[heap]"]
    other_regions = [
        r for r in rw_regions if r.path == "" or r.path.startswith("[stack:")
    ]

    for group in (stack_regions, heap_regions, other_regions):
        if not group:
            continue
        matches = scan_regions_for_capp(mem, group)
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            addrs = ", ".join(f"0x{m.ship_mgr_addr:x}" for m in matches)
            raise TrainerError(
                f"Ambiguous state: found multiple ShipManager candidates ({addrs}). "
                "Refusing to touch memory."
            )

    raise TrainerError(
        "Could not locate an active player ship in memory. "
        "Make sure a run is loaded (not on the main menu)."
    )


def print_state(state: ShipState) -> None:
    label = state.ship_name or state.blueprint or "<unknown>"
    if state.ship_name and state.blueprint:
        label = f"{state.ship_name} ({state.blueprint})"
    status = "DESTROYED" if state.destroyed else "ALIVE"
    print(f"PID:      {state.pid}")
    print(f"Ship:     {label} [{status}]")
    print(f"Hull:     {state.hull}/{state.max_hull}  (@ 0x{state.ship_mgr_addr + OFF_SM_HULL:x})")
    print(f"Fuel:     {state.fuel}  (@ 0x{state.ship_mgr_addr + OFF_SM_FUEL:x})")
    print(f"Missiles: {state.missiles}  ({state.missiles_source} @ 0x{state.missiles_addr:x})")
    print(f"Drones:   {state.drones}  ({state.drones_source} @ 0x{state.drones_addr:x})")
    print(f"Scrap:    {state.scrap}  (read-only display)")
    print(f"Pointers: CApp=0x{state.capp_addr:x} World=0x{state.world_addr:x} ShipMgr=0x{state.ship_mgr_addr:x}")


def apply_int_change(
    mem: ProcMem,
    label: str,
    addr: int,
    new_value: int,
    min_val: int,
    max_val: int,
    dry_run: bool,
) -> None:
    before = mem.i32(addr)
    if not (0 <= before <= MAX_SANE_RESOURCE):
        raise TrainerError(
            f"Unexpected current value for {label}: {before} (@ 0x{addr:x}); aborting."
        )
    clamped = max(min_val, min(max_val, new_value))
    if dry_run:
        print(f"[dry-run] {label}: {before} -> {clamped} (@ 0x{addr:x})")
        return
    mem.write_i32_verified(addr, clamped)
    print(f"{label}: {before} -> {clamped} (verified @ 0x{addr:x})")


def parse_hull_target(raw: str, current: int, max_hull: int) -> int:
    s = raw.strip().lower()
    if s in ("full", "max", "repair"):
        return max_hull
    if s.startswith("+") or s.startswith("-"):
        return current + int(s)
    return int(s)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Live CLI trainer for FTL: Advanced Edition 1.6.12 (FTL.amd64)"
    )
    parser.add_argument("--pid", type=int, help="Target FTL.amd64 PID (auto-detected if omitted)")
    parser.add_argument("--dry-run", action="store_true", help="Preview writes without modifying memory")

    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="Inspect current live ship state (read-only)")

    p_hull = sub.add_parser("hull", help="Repair hull (default: full, or N, or +N/-N)")
    p_hull.add_argument("value", nargs="?", default="full", help="full | N | +N | -N")

    p_fuel = sub.add_parser("fuel", help="Add fuel (default: +1)")
    p_fuel.add_argument("delta", nargs="?", type=int, default=1, help="Amount to add")

    p_mis = sub.add_parser("missile", aliases=["missiles"], help="Add missiles (default: +1)")
    p_mis.add_argument("delta", nargs="?", type=int, default=1, help="Amount to add")

    p_drn = sub.add_parser("drone", aliases=["drones"], help="Add drone parts (default: +1)")
    p_drn.add_argument("delta", nargs="?", type=int, default=1, help="Amount to add")

    sub.add_parser("rescue", help="Repair hull to full and add +1 fuel, +1 missile, +1 drone")
    return parser


def resolve_pid(explicit_pid: Optional[int]) -> int:
    if explicit_pid is not None:
        return explicit_pid
    pids = find_ftl_pids()
    if not pids:
        raise TrainerError("No running FTL.amd64 process found.")
    if len(pids) > 1:
        raise TrainerError(
            f"Multiple FTL.amd64 processes found ({pids}); pass --pid explicitly."
        )
    return pids[0]


def main() -> int:
    args = build_parser().parse_args()
    try:
        pid = resolve_pid(args.pid)
        need_write = args.cmd != "status" and not args.dry_run
        with ProcMem(pid, write=need_write) as mem:
            state = locate_player_ship(mem)

            if args.cmd == "status":
                print_state(state)
                return 0

            if state.destroyed:
                print(
                    "Warning: ship.bDestroyed is already 1; applying edits anyway.",
                    file=sys.stderr,
                )

            if args.cmd == "hull":
                target = parse_hull_target(args.value, state.hull, state.max_hull)
                apply_int_change(
                    mem,
                    "Hull",
                    state.ship_mgr_addr + OFF_SM_HULL,
                    target,
                    1,
                    state.max_hull,
                    args.dry_run,
                )
            elif args.cmd == "fuel":
                apply_int_change(
                    mem,
                    "Fuel",
                    state.ship_mgr_addr + OFF_SM_FUEL,
                    state.fuel + args.delta,
                    0,
                    MAX_SANE_RESOURCE,
                    args.dry_run,
                )
            elif args.cmd in ("missile", "missiles"):
                apply_int_change(
                    mem,
                    f"Missiles ({state.missiles_source})",
                    state.missiles_addr,
                    state.missiles + args.delta,
                    0,
                    MAX_SANE_RESOURCE,
                    args.dry_run,
                )
            elif args.cmd in ("drone", "drones"):
                apply_int_change(
                    mem,
                    f"Drones ({state.drones_source})",
                    state.drones_addr,
                    state.drones + args.delta,
                    0,
                    MAX_SANE_RESOURCE,
                    args.dry_run,
                )
            elif args.cmd == "rescue":
                apply_int_change(
                    mem,
                    "Hull",
                    state.ship_mgr_addr + OFF_SM_HULL,
                    state.max_hull,
                    1,
                    state.max_hull,
                    args.dry_run,
                )
                apply_int_change(
                    mem,
                    "Fuel",
                    state.ship_mgr_addr + OFF_SM_FUEL,
                    state.fuel + 1,
                    0,
                    MAX_SANE_RESOURCE,
                    args.dry_run,
                )
                apply_int_change(
                    mem,
                    f"Missiles ({state.missiles_source})",
                    state.missiles_addr,
                    state.missiles + 1,
                    0,
                    MAX_SANE_RESOURCE,
                    args.dry_run,
                )
                apply_int_change(
                    mem,
                    f"Drones ({state.drones_source})",
                    state.drones_addr,
                    state.drones + 1,
                    0,
                    MAX_SANE_RESOURCE,
                    args.dry_run,
                )
        return 0
    except PermissionError:
        print(
            "Permission denied opening FTL process memory "
            "(kernel.yama.ptrace_scope is likely 1).\n"
            f"Re-run with sudo, e.g.:\n  sudo python3 {sys.argv[0]} {args.cmd}",
            file=sys.stderr,
        )
        return 1
    except (TrainerError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
