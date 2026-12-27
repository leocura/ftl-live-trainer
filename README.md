# ftl-live-trainer

A tiny, zero-dependency live CLI memory trainer for **FTL: Advanced Edition 1.6.12** (Linux native `FTL.amd64`, GOG build).

Built to rescue an already-running ship without restarting the game, editing save files, injecting code, or sending signals.

## Why not save editing or existing tools?

- **Save editors** require quitting to menu/editing `continue.sav` and can't save a live mid-combat disaster directly.
- **Older Linux trainers** (such as `austinkeeley/ftl-cheat`) target FTL 1.6.9 with hardcoded offsets and don't repair hull.
- **FTL: Hyperspace** adds a great in-game console, but requires restarting with `LD_PRELOAD` (can't attach to an already-running vanilla session).

Because the Linux GOG `FTL.amd64` 1.6.12 binary is **non-PIE** and ships **unstripped with full DWARF debug info**, this trainer walks the exact verified object graph via `/proc/<pid>/mem` directly using Python 3's standard library.

## Supported Binary

| Field | Value |
| --- | --- |
| Game | FTL: Advanced Edition `1.6.12` (GOG Linux) |
| Binary | `FTL.amd64` (`x86-64`, non-PIE) |
| BuildID (SHA-1) | `47a4e60d29a116c2ffd02bbdc6f8fed2503baebb` |
| Runtime requirements | Linux, Python 3 (stdlib only) |

If your binary differs, the trainer refuses to touch memory when any instruction signature fails to match.

## Usage

**Pause FTL first.** On Linux systems with `kernel.yama.ptrace_scope=1` (the default on most distros), opening `/proc/<pid>/mem` requires `sudo`:

```bash
# 1. Read-only check: verify ship name, hull, fuel, missiles, drones, scrap
sudo python3 ftl_trainer.py status

# 2. Optional dry-run preview (no memory writes)
sudo python3 ftl_trainer.py --dry-run rescue

# 3. Full rescue: repair hull to max, +1 fuel, +1 missile, +1 drone
sudo python3 ftl_trainer.py rescue
```

Unpause briefly afterward so the HUD redraws.

### Commands

| Command | Effect |
| --- | --- |
| `status` | Read-only dump of ship name/blueprint, hull, fuel, missiles, drones, scrap, and resolved pointers |
| `rescue` | Repair hull to max and add `+1` fuel, `+1` missile, and `+1` drone part |
| `hull [value]` | Repair hull (`full`, `max`, `repair`, default: `full`), set to `N`, or adjust by `+N` (clamped to `[1, max_hull]`) |
| `fuel [delta]` | Add `delta` fuel (default: `1`, clamped to `[0, 100000]`) |
| `missile [delta]` | Add `delta` missiles (alias: `missiles`, default: `1`, clamped to `[0, 100000]`) |
| `drone [delta]` | Add `delta` drone parts (alias: `drones`, default: `1`, clamped to `[0, 100000]`) |

For negative deltas (e.g., testing), pass `--` before the negative number so `argparse` doesn't treat it as a flag:

```bash
sudo python3 ftl_trainer.py fuel -- -1
```

### Options

- `--pid PID` — target a specific `FTL.amd64` PID (auto-detected if omitted; aborts if multiple instances are found).
- `--dry-run` — resolve and validate everything and print intended changes without writing to memory.

## How It Works (Safety Checks)

Every invocation performs the following before writing a single byte:

1. **Code signature verification** — reads 16 bytes from the running process at `ShipManager::GetMissileCount` (`0x4bb590`), `ShipManager::GetDroneCount` (`0x4babd0`), and `Ship::DamageHull` (`0x4a15d0`) and aborts on any mismatch.
2. **Authoritative pointer-chain resolution** — scans `[stack]` first (then `[heap]` and anonymous `rw-p` mappings) for the `CApp` vtable pointer, avoiding stale heap objects from earlier runs in the same session, and validates the full chain:
   - `CApp` (`vptr == 0x769c10`, `Running == 1`)
   - `-> WorldManager` (`bStartedGame == 1`)
   - `-> CompleteShip` (`vptr == 0x769df0`)
   - `-> ShipManager` (`vptr == 0x774d30`, `iShipId == 0`, `bDestroyed` in `{0, 1}`, sane hull/fuel/scrap ranges)
   - `-> systemKey` vector (`std::vector<int>`, at least 5 entries):
     - If `systemKey[3] != -1`: reads/writes `WeaponSystem::missile_count` (`vptr == 0x786f50`, `+0x288`); otherwise uses `ShipManager::tempMissileCount` (`+0x8f4`).
     - If `systemKey[4] != -1`: reads/writes `DroneSystem::drone_count` (`vptr == 0x784f10`, `+0x260`); otherwise uses `ShipManager::tempDroneCount` (`+0x8f0`).
3. **Uniqueness check** — if more than one distinct `ShipManager` passes validation, aborts instead of guessing.
4. **Read-back verification** — re-reads every written 4-byte `int32` immediately after `os.pwrite` and verifies the value matches.

## Verified Offsets (`FTL.amd64` 1.6.12)

### Vtable Pointers (`_ZTV... + 0x10`)

| Class | Address |
| --- | --- |
| `CApp` | `0x769c10` |
| `CompleteShip` | `0x769df0` |
| `ShipManager` | `0x774d30` |
| `WeaponSystem` | `0x786f50` |
| `DroneSystem` | `0x784f10` |

### Struct Offsets

| Struct | Member | Offset |
| --- | --- | --- |
| `CApp` | `Running` | `0x08` |
| `CApp` | `world` | `0x18` |
| `WorldManager` | `playerShip` | `0x00` |
| `WorldManager` | `bStartedGame` | `0x1528` |
| `CompleteShip` | `shipManager` | `0x10` |
| `ShipManager` | `iShipId` | `0x08` |
| `ShipManager` | `weaponSystem` | `0x88` |
| `ShipManager` | `droneSystem` | `0x90` |
| `ShipManager` | `ship.hullIntegrity.first` | `0x188` |
| `ShipManager` | `ship.hullIntegrity.second` | `0x18c` |
| `ShipManager` | `fuel_count` | `0x610` |
| `ShipManager` | `bDestroyed` | `0x615` |
| `ShipManager` | `systemKey._M_start` / `_M_finish` | `0x658` / `0x660` |
| `ShipManager` | `currentScrap` | `0x670` |
| `ShipManager` | `myBlueprint.blueprintName` | `0x758` |
| `ShipManager` | `myBlueprint.name.data` | `0x760` |
| `ShipManager` | `tempDroneCount` | `0x8f0` |
| `ShipManager` | `tempMissileCount` | `0x8f4` |
| `WeaponSystem` | `missile_count` | `0x288` |
| `DroneSystem` | `drone_count` | `0x260` |

## Re-deriving Offsets for Another Linux Build

If you have a different unstripped `FTL.amd64` build:

```bash
# Vtables (add 0x10 to each address)
nm -C /path/to/FTL.amd64 | grep -E 'vtable for (CApp|CompleteShip|ShipManager|WeaponSystem|DroneSystem)$'

# Struct offsets & method signatures from DWARF
gdb -batch /path/to/FTL.amd64 \
  -ex 'p/x &((CApp*)0)->world' \
  -ex 'p/x &((WorldManager*)0)->bStartedGame' \
  -ex 'p/x &((ShipManager*)0)->ship.hullIntegrity' \
  -ex 'p/x &((ShipManager*)0)->fuel_count' \
  -ex 'p/x &((WeaponSystem*)0)->missile_count' \
  -ex 'p/x &((DroneSystem*)0)->drone_count' \
  -ex 'disassemble ShipManager::GetMissileCount' \
  -ex 'disassemble ShipManager::GetDroneCount' \
  -ex 'disassemble Ship::DamageHull'
```

Update the constants and `CODE_SIGNATURES` in `ftl_trainer.py` accordingly.

## Notes

- Tested for single-player use on vanilla FTL: Advanced Edition 1.6.12 (GOG Linux).
- Contains **no** game binaries, assets, or copyrighted data.
- `ship.bDestroyed == 1` triggers a warning on stderr before writes proceed (in case you caught the ship before explosion completes).
- `scrap` is displayed read-only by `status`.
