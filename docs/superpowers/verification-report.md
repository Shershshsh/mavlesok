# Mavlessok Verification Report

## Environment & Build

- **Branch / Base / Commit:** `feat/mavlessok` (base `main` at `4eaf4fa`, code commit `8f1bcb0`)
- **Host:** macOS `arm64`, primary physical interface `en0` (`192.168.1.107`, gateway `192.168.1.1`, MTU `1500`), pre-existing interfaces `utun0`–`utun3`
- **Bundled Cores:** `sing-box 1.13.21`, `xray 26.11.9`
- **App Bundle:** `build/Mavlessok.app` built via `bash scripts/build-app.sh` and verified with `codesign --verify --deep --strict --verbose=4 build/Mavlessok.app` (`valid on disk`, `satisfies its Designated Requirement`)

---

## Tier 1 & Tier 2 — Automated Suite (`swift test`)

- **Command:** `CLANG_MODULE_CACHE_PATH=/tmp/mavlessok-clang-cache SWIFT_MODULE_CACHE_PATH=/tmp/mavlessok-swift-cache swift test --disable-sandbox --manifest-cache local --cache-path /tmp/mavlessok-spm-cache -Xswiftc -warnings-as-errors`
- **Result:** `Test run with 242 tests passed after 9.115 seconds.` (0 failures, 0 warnings; an initial parallel run hit a 1s contention timeout in `AppQuitCoordinator` that passed immediately on rerun in `1.492s`)
- **Covered Subsystems:**
  - `MavlessokCore`: `ProfileParser`, `RoutingRules`, `XrayConfigBuilder` (`xray -test`), `SingBoxConfigBuilder` (`sing-box check`, local TLS sniff, non-TUN startup), `RussiaPackManager` (offline `.lst` `1165` inside / `39` outside, `.ua` exclusion), `RuleSetManager`, `DnsProbePacket`, `ProcessCommandRunner` (`0` `waitUntilExit` occurrences in `Sources/`).
  - `MavlessokHelperKit`: `DnsRestoreJournal`, `MacNetworkManager` (`utun` selection, MTU clamping, `scutil`/`networksetup` DNS mutation & restore), `SessionActor` (`kill -9` core crash rollback, helper restart recovery, `resetNetwork()`), `UnixSocketServer` (`--allowed-client-prefix`, UID check, FIFO ordering, `SIGPIPE` hardening).
  - `MavlessokAppKit` / App: `KeychainStore`, `ProfileStore`, `HelperClient`, `BypassPingService`, `ExternalIPService`, `ProcessDiscoveryService`, `NetworkEventMonitor`, `HelperInstaller`, `RoutingViewModel`, `MonitorViewModel`, `AppViewModel` (including diagnostic export redaction), SwiftUI views/theme, and `AppLifecycleDelegate`.

---

## Tier 3A — Live Real-macOS LaunchDaemon & Xray TUN Smoke Verification

### 1. App Launch & Non-Root Startup
- Launched `build/Mavlessok.app` cleanly with zero crash reports in `~/Library/Logs/DiagnosticReports` or `/Library/Logs/DiagnosticReports`.
- Background startup populated `~/Library/Application Support/mavlessok/inside.json` (`1165` `domain_suffix` entries), `outside.json` (`39` entries), and downloaded `geo-v1.13/geosite-category-ads-all.srs` (`8,252` bytes).

### 2. Privileged LaunchDaemon Install & Boot Persistence
- Installed via macOS administrator authorization (`HelperInstaller`):
  - `/Library/PrivilegedHelperTools/com.mavlessok.helper` (`0755`)
  - `/Library/LaunchDaemons/com.mavlessok.helper.plist` (`0644`)
  - `/Library/Application Support/com.mavlessok.helper` (`0700`)
  - `/var/run/mavlessok/helper.sock`
  - `/Library/Logs/mavlessok-helper`
- Helper ran as `uid=0, euid=0` with `allowedUID=501`, `helper-version 1.0.0`, and detected `sing-box=1.13.21, xray=26.11.9`.
- Survived full macOS reboot: `launchd` automatically restarted `com.mavlessok.helper` at boot (`PID 307`) and rotated debug log `mavlessok-helper_debug_20261216_144947_074.log` when the `debug.enabled` marker was present.

### 3. Live Xray TUN & DNS Diff (Before -> During -> After)
- **Before connection:**
  - Interfaces: `utun0`–`utun3` only.
  - `networksetup -getdnsservers Wi-Fi`: `There aren't any DNS Servers set on Wi-Fi.`
  - `scutil --dns` resolver #1: `nameserver[0] : 192.168.1.1`, `if_index : 11 (en0)`.
- **During active Xray TUN (`xray 26.11.9`, `Rule` mode with `russia_pack`, `telegram_combo`, `discord_combo`, `geosite:google`):**
  - Helper selected unused `utun99` (`mtu 1400`, `172.28.240.2 --> 172.28.240.1`).
  - Installed IPv4 TUN routes (`1`, `2/7`, `4/6`, `8/5`, `16/4`, `32/3`, `64/2`, `128.0/1`).
  - `networksetup -getdnsservers Wi-Fi`: `172.28.240.2`.
  - `scutil --dns` resolver #1: `nameserver[0] : 172.28.240.2` (`Reachable,Local Address,Directly Reachable Address`).
  - DNS resolution verified (`example.com` -> `104.20.23.154`, `172.66.147.243`).
  - `utun99` traffic counters increased (`Ipkts 2722 -> 3546`, `Ibytes 785,152 -> 1,670,150`) while pre-existing `utun0`–`utun3` stayed at `0` `Ipkts`.
  - Russia Pack domains routed through TUN (`www.instagram.com` `HTTP 200`, `403,710` bytes; `www.youtube.com` `HTTP 200`), while non-listed external IP checks (`ipinfo.io/ip`, `checkip.amazonaws.com`) routed direct via `en0` (`<DIRECT_ISP_IP>`).
- **After clean helper shutdown (`SIGTERM`) & reboot:**
  - `utun99` and all TUN CIDR routes completely removed.
  - `networksetup -getdnsservers Wi-Fi` restored to `There aren't any DNS Servers set on Wi-Fi.`
  - `scutil --dns` resolver #1 restored to `nameserver[0] : 192.168.1.1`, `if_index : 11 (en0)`.

### 4. macOS DNS / `auto_route` Assessment
- No issues detected during live macOS TUN operation or teardown; no modifications were needed in `MacNetworkManager.swift` or `ConfigBuilders.swift`.

---

## Tier 3B — Autonomous Sandboxed Verification

Tested against sanitized profile `vless://<REDACTED>@<PROXY_NODE_IP>:443?...#GE` (`VLESS XHTTP + Reality`):
- `ProfileParser`: `core=xray`, `host=<PROXY_NODE_IP>`, `port=443`, `isIP=true`, `remark=GE`.
- Direct bypass ping: `139 ms`.
- `XrayConfigBuilder` & sandboxed `xray -test`: `Configuration OK` / `exit=0` in both `global` and `rule` modes.
- Live sandboxed `Global` vs `Rule` routing via bundled `xray`:
  - `global` mode: `https://ipinfo.io/ip` -> `<PROXY_NODE_IP>` (proxied), `https://www.instagram.com` -> `HTTP 200`.
  - `rule` mode (`russia_pack`): `https://ipinfo.io/ip` -> `<DIRECT_ISP_IP>` (direct), `https://www.instagram.com` -> `HTTP 200` (proxied).
- Offline `.lst` cold-start & bundled `sing-box check`: parsed `inside_base.lst` (`1165` rules) and `outside_base.lst` (`39` rules), generated source rule-set JSONs, and verified `sing-box check` -> `exit=0` with empty stderr.

---

## Explicitly Unexercised Live-Root Items (Covered by Tier 1/2 Automated Tests)

- **Live root `sing-box` TUN (`auto_route: true`):** Not exercised against a live `hy2://` or `vless ws` server because only a `VLESS XHTTP + Reality` (`xray`) test link was provided. `sing-box check`, TLS sniff, non-TUN startup, and `MacNetworkManager` `SingBoxDNSStrategy` are verified by Tier 1/2 automated tests and offline sandbox checks.
- **Live root `sudo kill -9 <core_pid>`, `sudo launchctl kickstart -k`, and Wi-Fi toggle / sleep-wake:** Not executed via `sudo` in this live session. Covered by `SessionActor` crash-rollback/restart tests, `DnsRestoreJournal` tests, and `NetworkEventMonitor` tests in `swift test`; clean helper `SIGTERM` shutdown and full macOS reboot recovery were observed live.
