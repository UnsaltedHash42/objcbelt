```
 ██████╗ ██████╗      ██╗ ██████╗██████╗ ███████╗██╗  ████████╗
██╔═══██╗██╔══██╗     ██║██╔════╝██╔══██╗██╔════╝██║  ╚══██╔══╝
██║   ██║██████╔╝     ██║██║     ██████╔╝█████╗  ██║     ██║
██║   ██║██╔══██╗██   ██║██║     ██╔══██╗██╔══╝  ██║     ██║
╚██████╔╝██████╔╝╚█████╔╝╚██████╗██████╔╝███████╗███████╗██║
 ╚═════╝ ╚═════╝  ╚════╝  ╚═════╝╚═════╝ ╚══════╝╚══════╝╚═╝
        m a c O S   r e c o n   ·   l o w e s t - l e v e l   A P I s
```

<p align="center">
  <img src="https://img.shields.io/badge/platform-macOS%2012%2B-555?logo=apple" alt="platform">
  <img src="https://img.shields.io/badge/language-Objective--C-438eff" alt="language">
  <img src="https://img.shields.io/badge/subprocesses-0-2ea44f" alt="zero subprocesses">
  <img src="https://img.shields.io/badge/modules-18-orange" alt="18 modules">
  <img src="https://img.shields.io/badge/deps-system%20frameworks%20only-lightgrey" alt="no deps">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT">
</p>

# ObjCBelt

A native Objective-C tool for **macOS host reconnaissance** during authorized purple-team
engagements. 18 modules across credentials, persistence, security posture, network, cloud
configs, browsers, and more — with MITRE ATT&CK mapping and JSON/HTML reporting.

The twist: ObjCBelt **never shells out**. Where other survey tools spawn `defaults`, `security`,
`system_profiler`, `lsof`, `dscl`, or `sqlite3`, ObjCBelt reaches for the **lowest-level API that
backs each of those tools** — a syscall, an IOKit match, a libproc call, a direct sqlite handle.
No child processes, no `argv` breadcrumbs, no interpreter on disk: one self-contained binary.

Inspired by [SwiftBelt](https://github.com/cedowens/SwiftBelt) by Cedric Owens.

## Quick start

```sh
git clone https://github.com/UnsaltedHash42/objcbelt.git
cd objcbelt
make                                # builds ./objcbelt

./objcbelt                          # all modules, console output
./objcbelt --json --html --mitre    # full scan + reports + ATT&CK annotations
./objcbelt credentials cloud        # selected modules only
./objcbelt --json --diff base.json  # diff against a baseline
```

Builds with the Xcode command-line tools (`clang`). Links Foundation, IOKit, SystemConfiguration,
Security, CoreWLAN, AppKit, CoreGraphics, OpenDirectory, DiskArbitration, and `libsqlite3` — all
shipped with macOS.

## Sample output

```
=== SIP, Gatekeeper, FileVault, firewall, remote access status ===
[info] SIP: enabled
[medium] Application Firewall is DISABLED
[medium] Remote Login (SSH) is ON

=== SSH keys, cloud credentials, tokens, keychain info ===
[high] SSH private keys found (3) [T1552.001]
    /Users/x/.ssh/id_ed25519
[high] AWS credential profiles [T1552.001]
    default, prod
[critical] Azure access tokens file [T1552.001]

=== Active connections, listening ports, DNS, VPN profiles ===
[info] Listening services (34) [T1046]
    ControlCenter:7000
    sshd:22
  [success] 9 findings in 1s
```

## Modules

Every module is one self-registering `OBModule` subclass. `--mitre` appends the technique IDs
shown below; `--list-modules` prints the live list.

| Module | Surfaces | Lowest-level source | ATT&CK |
|--------|----------|---------------------|--------|
| `system_info` | Hostname, OS, hardware, IPs, Wi-Fi, screen-lock, AD bind | `sysctl`, `getifaddrs`, `CGSessionCopyCurrentDictionary`, IOKit, OpenDirectory | T1082, T1016, T1033 |
| `security_posture` | SIP, Gatekeeper, FileVault, firewall, SSH/ARD, XProtect | `csr_get_active_config`, IOKit APFS, launchd overrides, plists | T1518, T1562.001 |
| `security_tools` | 26 EDR/AV/monitoring products | `libproc` process scan + path checks | T1518.001 |
| `tcc_permissions` | Full Disk Access, screen capture, accessibility, cam/mic | `libsqlite3` on `TCC.db` (`auth_value`), `access()` | T1069, T1082 |
| `local_users` | Accounts, admins, sudoers, logins, pw policy | `getgrnam`, `getgroups`, `utmpx`, OpenDirectory | T1087, T1033, T1069 |
| `credentials` | SSH keys, AWS/GCP/Azure, kube, gh, `.netrc`, keychains | dir/plist reads, `SecKeychainCopySearchList` | T1552.001, T1555 |
| `cloud` | Terraform, SSO tokens, DO, Vercel, Fly, npm | scoped dir walks, INI/plist parsing | T1552.001, T1580 |
| `persistence` | LaunchAgents/Daemons, BTM, cron, hooks, hidden execs | dir walks, `lstat`, plist + `.btm` parsing | T1543, T1547, T1053 |
| `network` | Listening ports, connections, DNS, VPN, SMB, gateway, ARP | `libproc` sockets, `SCDynamicStore`, `PF_ROUTE` sysctl, `getfsstat` | T1049, T1046, T1135 |
| `installed_apps` | Apps, kexts, system extensions, CA certs | dir scan, `KextManagerCopyLoadedKextInfo`, `SecItemCopyMatching` | T1518, T1547.006, T1553.004 |
| `developer_tools` | Homebrew, Docker, Xcode, langs, git config | `readlink`, PATH probes, Cellar/plist reads | T1592.002, T1518 |
| `browser` | Safari/Chrome/Firefox history, logins, cookies, quarantine | `libsqlite3` read-only `immutable=1`, JSON parse | T1217, T1539, T1552.001 |
| `shell_history` | Bash/Zsh/Fish, iPython, Atuin + secret patterns | file reads, `NSRegularExpression`, sqlite | T1552.003 |
| `slack_data` | Slack workspaces, cookies, Teams/Discord | JSON parse, `libsqlite3` | T1539, T1119 |
| `user_activity` | Clipboard, Airdrop, Bluetooth, recent docs | `NSPasteboard`, `CFPreferences`, plist reads | T1119, T1005 |
| `usb_devices` | USB/Thunderbolt devices, external volumes, disks | IOKit (`IOUSBHostDevice`, `IOMedia`), `getfsstat` | T1082, T1005 |
| `icloud` | iCloud account, Find My Mac, Drive, Keychain | plist reads, `SecKeychain*` | T1082, T1552.001 |
| `mdm_domain` | AD bind, MDM enrollment, Jamf/Intune/Kandji, profiles | OpenDirectory, marker + plist reads | T1082, T1069, T1518 |

## Output

A timestamped `objcbelt_results_*/` directory:

```
objcbelt_results_20260625_143000/
├── logs/
│   ├── system_info.log     # human-readable, per module
│   ├── system_info.json    # per-module findings (with --json)
│   └── ...
├── report.json             # consolidated (--json) — SIEM-ready
└── report.html             # self-contained dark-theme report (--html)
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

## Adding a module

Drop one `.m` into `src/modules/` and add its name to the order list in `src/main.m`:

```objc
#import "../ob.h"

@interface OBMyCheck : OBModule @end
@implementation OBMyCheck
OB_REGISTER()                                   // self-registers via +load
+ (NSString *)moduleName { return @"my_check"; }
+ (NSString *)moduleDescription { return @"What it does"; }
+ (NSString *)mitreTechniques { return @"T1082"; }

- (int)run {                                    // 0=success, 1=partial, 2=skipped
    [self finding:@"high" title:@"Something" details:@"detail" mitre:@"T1082"];
    [self info:@"context line"];
    return 0;
}
@end
```

## Architecture

```
objcbelt/
├── Makefile
└── src/
    ├── ob.h            # module base class, run context, registry, low-level helpers
    ├── core.m          # emit/log, module runner, POSIX/sqlite/libproc helpers
    ├── json.m          # JSON escaping + finding serialization
    ├── mitre.m         # ATT&CK technique/tactic lookup
    ├── report.m        # JSON/HTML reports, summary, diff engine
    ├── main.m          # CLI parsing, module orchestration
    └── modules/*.m     # the 18 modules
```

## Design notes & honesty caveats

Where modern macOS removed or root-gated a low-level data source, ObjCBelt prefers an honest
in-process read over spawning a CLI:

- **Gatekeeper** master switch lives in the root-only `/var/db/SystemPolicy` database. Without
  root the module reports *undetermined (root required)* rather than parsing `spctl` output.
- **FileVault** reports the Data-role APFS volume's `Encrypted` state via IOKit. On Apple Silicon
  the data volume is always encrypted at rest, so this reflects volume encryption rather than
  specifically whether a passphrase wraps the key.
- **Application Firewall** is read from `com.apple.alf.plist`; an absent live plist is treated as
  disabled — matching `socketfilterfw`'s own default behavior.
- **TCC** queries the modern `auth_value >= 2` schema (falling back to legacy `allowed = 1`),
  fixing a latent bug in BashBelt that only ever checked `allowed`.
- **Bluetooth** paired devices come from `com.apple.Bluetooth.plist`, not the IOBluetooth API
  (which blocks initializing CoreBluetooth on hosts with no Bluetooth daemon).
- **Docker / language runtimes** are reported by presence and path; live versions and running
  containers require executing those binaries, which the no-subprocess design avoids.

## Legal

For authorized security assessments only. Ensure you have written permission before running on
any system you do not own. Unauthorized use may violate local laws.

## License

MIT — see [LICENSE](LICENSE).
