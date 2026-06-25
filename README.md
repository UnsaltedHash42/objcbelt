```
  ___  _     _  ____ ___      _ _
 / _ \| |__ (_)/ ___| _ )___| | |_
| | | | '_ \| | |   | _ \/ -_) |  _|
| |_| | |_) | | |___|___/\___|_|\__|
 \___/|_.__// |\____|
          |__/   macOS recon · lowest-level APIs · zero subprocesses
```

# ObjCBelt

A native Objective-C tool for macOS host reconnaissance during authorized purple-team
engagements. 18 modules covering credentials, persistence, security posture, network, cloud
configs, and more — with MITRE ATT&CK mapping and JSON/HTML reporting — built to use the
**lowest-level macOS APIs available** instead of shelling out to `defaults`, `security`,
`system_profiler`, `lsof`, `dscl`, `sqlite3`, etc.

Inspired by [SwiftBelt](https://github.com/cedowens/SwiftBelt) by Cedric Owens.

## Why native?

- **No subprocesses.** Every check uses a syscall, framework, or library call directly —
  nothing spawns `/bin/sh` or an Apple CLI. Smaller process-tree footprint, no `argv` artifacts.
- **Lowest-level data sources** — examples:
  - SIP via the `csr_get_active_config` syscall (not `csrutil`)
  - Listening ports / connections via `libproc` (`proc_pidfdinfo`, the API `lsof` itself uses)
  - DNS / proxies via `SCDynamicStore`; default gateway + ARP via the `PF_ROUTE` sysctl
  - Hardware, USB, Thunderbolt, kexts via IOKit (`IOServiceGetMatchingServices`, `KextManagerCopyLoadedKextInfo`)
  - Screen-lock via `CGSessionCopyCurrentDictionary`; interfaces via `getifaddrs`
  - TCC / browser / Slack databases via `libsqlite3` opened read-only + `immutable=1` (no temp copy)
  - Keychains via `SecKeychain*`; AD/MDM via OpenDirectory; plists parsed in-process
- **Single self-contained binary**, no interpreter, no dependencies beyond system frameworks.

## Build

```sh
make            # produces ./objcbelt
```

Requires the Xcode command-line tools (`clang`). Links Foundation, IOKit, SystemConfiguration,
Security, CoreWLAN, AppKit, CoreGraphics, OpenDirectory, DiskArbitration, and `libsqlite3`.

## Usage

```sh
./objcbelt                          # all modules, console output
./objcbelt --json --html --mitre    # full scan + reports + ATT&CK annotations
./objcbelt credentials cloud        # selected modules only
./objcbelt --json --diff base.json  # compare against a baseline
```

```
OPTIONS
  -h, --help           Show help
  --version            Show version
  --list-modules       List available modules
  --quiet              Suppress console output (logs still saved)
  --no-color           Disable ANSI color codes
  --privileged         Enable checks needing elevated reads (keychain certs, sudoers)
  --json               Consolidated JSON report
  --html               Self-contained HTML report
  --mitre              Annotate findings with MITRE ATT&CK technique IDs
  --diff <file>        Compare against a baseline JSON report
  --output-dir <dir>   Custom output directory
```

Output mirrors BashBelt: a timestamped `objcbelt_results_*/` directory with per-module
`logs/*.log` (+ `*.json` when `--json`), plus consolidated `report.json` / `report.html`.

## Modules

Identical coverage to BashBelt: `system_info`, `security_posture`, `security_tools`,
`tcc_permissions`, `local_users`, `credentials`, `cloud`, `persistence`, `network`,
`installed_apps`, `developer_tools`, `browser`, `shell_history`, `slack_data`,
`user_activity`, `usb_devices`, `icloud`, `mdm_domain`. See `--list-modules`.

Each module is one `OBModule` subclass in `src/modules/`. A module registers itself with
`OB_REGISTER()` (a `+load` hook) and overrides `moduleName` / `moduleDescription` /
`mitreTechniques` / `run`. Drop a new `.m` file in `src/modules/` and add its name to the order
list in `src/main.m` to extend.

## Architecture

```
objcbelt/
├── Makefile
├── src/
│   ├── ob.h            # module base class, context, registry, low-level helpers
│   ├── core.m          # emit/log, module runner, POSIX/sqlite/libproc helpers
│   ├── json.m          # JSON escaping + finding serialization
│   ├── mitre.m         # ATT&CK technique/tactic lookup
│   ├── report.m        # JSON/HTML reports, summary, diff engine
│   ├── main.m          # CLI parsing, module orchestration
│   └── modules/*.m     # the 18 modules
```

## Differences vs the bash version

Where modern macOS has removed or root-gated a low-level data source, ObjCBelt prefers an
honest in-process read over spawning a CLI:

- **Gatekeeper master switch** lives in the root-only `/var/db/SystemPolicy` database on current
  macOS. Without root, the module reports "undetermined (root required)" rather than parsing
  `spctl` output.
- **FileVault**: reports the Data-role APFS volume's `Encrypted` state via IOKit. On Apple
  Silicon the data volume is always encrypted at rest, so this reflects volume encryption rather
  than specifically whether a passphrase protects the key.
- **Application Firewall**: read from `com.apple.alf.plist`; absence of the live plist is treated
  as disabled (matching `socketfilterfw`'s own default behavior).
- **TCC**: queries the modern `auth_value >= 2` schema (falling back to the legacy `allowed = 1`),
  fixing a latent bug in the bash version that only checked `allowed`.
- **Bluetooth paired devices** are read from `com.apple.Bluetooth.plist` rather than the
  IOBluetooth API, which blocks on hosts without a Bluetooth daemon.
- **Docker / language runtimes**: reported by presence and path. Live version strings and
  running-container lists require executing those binaries, which the no-subprocess design avoids.

## Legal

For authorized security assessments only. Ensure written permission before running on any system
you do not own.

## License

MIT — see [LICENSE](LICENSE).
