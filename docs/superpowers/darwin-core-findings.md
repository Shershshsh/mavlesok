# Darwin Core Compatibility Spike Findings (`sing-box 1.13.21` & `Xray-core 26.11.9`)

**Date:** 2026-12-11  
**Host Environment:** `Darwin arm64` (`macOS 26.5.1` / CLT), binary artifacts staged in `.cores/` via `scripts/fetch-cores.sh` and ad-hoc signed with `codesign --force --sign -`.

---

## 1. Executive Verdict

| Area | Verdict | Impact on `MavlessokCore` / `MavlessokHelper` / `MavlessokApp` |
| --- | --- | --- |
| `sing-box 1.13.21` (`darwin/arm64`) | **Verified PASS** | Build tags include `with_quic` and `with_clash_api`. `store_rdrc: true` and `default_domain_resolver: "local-dns"` pass `sing-box check`; `store_dns` fails as expected. `rule-set compile`/`decompile` work cleanly. Readiness/route logs go to **stderr**. |
| `xray 26.11.9` `"process"` rules on Darwin | **SUPPORTED (pass `-test` AND live runtime)** | Set `processRuleSupportedOnDarwin = true` in `XrayConfigBuilder`. Darwin Xray uses `libproc` (`proc_pidpath` / `proc_pidinfo` / `proc_pidfdinfo`) and matches **case-sensitive** exact executable basename or exact full path. Do **not** lowercase process names. |
| `xray 26.11.9` readiness & access logs | **Verified PASS (with critical `log.access` constraint)** | When `log.access` is **omitted** (`{"loglevel": "info"}`), Xray emits both `[Warning] core: Xray 26.11.9 started` and `" accepted "` lines (`[tun-in -> ...]` / `[tun-in >> ...]`) to **stdout**. Setting `"access": "stdout"` writes to a `./stdout` file in `cwd` instead of console stdout — **never** set `"access": "stdout"`. |

---

## 2. Downloaded & Signed Core Binaries (`.cores/`)

Executed `bash scripts/fetch-cores.sh` (exit code `0`) and verified ad-hoc signatures (`codesign -dv --verbose=2`):

- `.cores/sing-box` (`-rwxr-xr-x`, 49,916,464 bytes, `Format=Mach-O thin (arm64)`, `Signature=adhoc`)
- `.cores/xray` (`-rwxr-xr-x`, 32,578,048 bytes, `Format=Mach-O thin (arm64)`, `Signature=adhoc`)
- `.cores/geosite.dat` (`-rw-r--r--`, 7,760,982 bytes)
- `.cores/geoip.dat` (`-rw-r--r--`, 2,950,563 bytes)

### Verbatim Version Outputs

`./.cores/sing-box version`:
```text
sing-box version 1.13.21

Environment: go1.26.5 darwin/arm64
Tags: with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api,with_tailscale,with_ccm,with_ocm,with_naive_outbound,badlinkname,tfogo_checklinkname0
Revision: 628cb31ffa79cffffd34c2f9cde6cae044e4fc12
CGO: enabled
```

`./.cores/xray version`:
```text
Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 darwin/arm64)
A unified platform for anti-censorship.
```

---

## 3. Spike 1: Xray 26.11.9 `"process"` Rule Support on Darwin

### 3.1 Config Validation (`xray -test -c <tmp>`)

Tested separately with a minimal SOCKS inbound + `freedom` outbound config (`routing.domainStrategy = "AsIs"`):

1. `"process": ["self/"]` → exit code `0`, `STDERR` empty:
   ```text
   Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 darwin/arm64)
   A unified platform for anti-censorship.
   2026/12/11 00:32:40.978149 [Info] infra/conf/serial: Reading config: &{Name:/var/folders/_n/qv0ypndn0xvgfc1r27chd3240000gn/T/tmp3dvgux9h.json Format:json}
   Configuration OK.
   ```
2. `"process": ["Telegram"]` → exit code `0`, `STDERR` empty:
   ```text
   Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 darwin/arm64)
   A unified platform for anti-censorship.
   2026/12/11 00:32:40.990192 [Info] infra/conf/serial: Reading config: &{Name:/var/folders/_n/qv0ypndn0xvgfc1r27chd3240000gn/T/tmpl0r7aq4y.json Format:json}
   Configuration OK.
   ```
3. `"process": ["/Applications/Telegram.app/Contents/MacOS/Telegram"]` → exit code `0`, `STDERR` empty:
   ```text
   Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 darwin/arm64)
   A unified platform for anti-censorship.
   2026/12/11 00:32:41.004058 [Info] infra/conf/serial: Reading config: &{Name:/var/folders/_n/qv0ypndn0xvgfc1r27chd3240000gn/T/tmpoxknu5o7.json Format:json}
   Configuration OK.
   ```
4. Full blueprint `tun-in` + 6 DNS servers (`https://1.1.1.1/dns-query`, `https://8.8.8.8/dns-query`, `1.1.1.1`, `8.8.8.8`) + `geosite:category-ads-all` + `geoip:private` + `"process": ["self/"]` + `"process": ["Telegram", "/Applications/Telegram.app/Contents/MacOS/Telegram"]` → exit code `0`, `Configuration OK.` (confirming `.cores/geosite.dat` and `.cores/geoip.dat` resolve automatically next to `.cores/xray`).

### 3.2 Binary & Live Runtime Verification

Inspecting `.cores/xray` confirms Darwin-native process matching is compiled in:
- `github.com/xtls/xray-core/common/net/find_process_darwin.go`
- `libc_proc_pidinfo_trampoline`, `libc_proc_pidfdinfo_trampoline`, `libc_proc_pidpath_trampoline`
- `github.com/xtls/xray-core/app/router.(*ProcessNameMatcher).Apply`

To verify live runtime matching (not just config parsing), a local Python process sent TCP traffic through a temporary `xray run` SOCKS5 inbound (`tag: "tun-in"`) to a local echo listener on `127.0.0.1`, with test rules routing matched processes to `"block"` (`blackhole`) and fallback to `"direct"` (`freedom`).

The client process's real `proc_pidpath` via `libSystem` was:
`/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python` (basename `Python`).

| Rule `"process"` value | Result | Verbatim `STDOUT` log evidence |
| --- | --- | --- |
| `["Python"]` (exact basename, exact case) | **Matched (`block`)** | `2026/12/11 00:34:39.976154 from tcp:127.0.0.1:56484 accepted tcp:127.0.0.1:56480 [tun-in -> block]` |
| `["python"]` (wrong case) | Did not match (`direct`) | `2026/12/11 00:34:40.376355 from tcp:127.0.0.1:56489 accepted tcp:127.0.0.1:56485 [tun-in -> direct]` |
| `["/Library/.../Python.app/Contents/MacOS/Python"]` (exact full `proc_pidpath`) | **Matched (`block`)** | `2026/12/11 00:34:40.943560 from tcp:127.0.0.1:56495 accepted tcp:127.0.0.1:56491 [tun-in -> block]` |
| `["Python.app/"]` (arbitrary path substring) | Did not match (`direct`) | `2026/12/11 00:34:41.351742 from tcp:127.0.0.1:56500 accepted tcp:127.0.0.1:56496 [tun-in -> direct]` |
| `["NonExistentApp"]` | Did not match (`direct`) | `2026/12/11 00:34:41.921000 from tcp:127.0.0.1:56506 accepted tcp:127.0.0.1:56502 [tun-in -> direct]` |

**Conclusion for Task 3/4 & UI:**
- `XrayConfigBuilder` should keep `processRuleSupportedOnDarwin = true` (emitting `"process": ["self/"]` and user/preset `"process"` rules).
- macOS process rules in `ProcessRuleValidator`, `telegram_combo` (`["Telegram", "Telegram Lite"]`), `discord_combo` (`["Discord", "Discord Helper", ...]`), and the UI process picker **must preserve exact binary case** (matching `proc_pidpath` / `NSRunningApplication.executableURL?.lastPathComponent` or full executable path).

---

## 4. Spike 2: Xray 26.11.9 Startup Line & Access Log Format

Tested `xray run -c <tmp>` with `socks` inbound (`tag: "tun-in"`) and `"log": { "loglevel": "info" }` (with `access` omitted vs `"access": "stdout"`):

1. **`log.access` omitted (`{"loglevel": "info"}`):**
   - Both startup readiness and connection access logs are emitted to **`STDOUT`** (`STDERR` is empty):
   - Startup readiness line (verbatim):
     ```text
     2026/12/11 00:33:52.444399 [Warning] core: Xray 26.11.9 started
     ```
     Matches `docs/01` §6.2 rule: contains `"[Warning] core: Xray"` and ends with `" started"`.
   - Access log line when a rule matches (`routing.rules` contains matching rule):
     ```text
     2026/12/11 00:33:52.598119 from tcp:127.0.0.1:56424 accepted tcp:127.0.0.1:56420 [tun-in -> direct]
     ```
   - Access log line when no rule matches (`routing.rules: []`, falling back to `outbounds[0]`):
     ```text
     2026/12/11 00:34:39.405882 from tcp:127.0.0.1:56478 accepted tcp:127.0.0.1:56473 [tun-in >> direct]
     ```
     Both `->` and `>>` formats match `docs/01` §6.3 `parse_access_event`.

2. **`log.access` set to `"stdout"` (`{"loglevel": "info", "access": "stdout"}`):**
   - **Gotcha:** `STDOUT` contains **no** `" accepted "` lines at all! Xray treats `"stdout"` as a relative file path and creates `./stdout` (`0600`) in the working directory containing:
     ```text
     2026/12/11 00:33:53.731825 from tcp:127.0.0.1:56436 accepted tcp:127.0.0.1:56432 [tun-in -> direct]
     ```
   - **Rule:** `XrayConfigBuilder` MUST omit `log.access` (emit only `{"loglevel": "info"}`).

---

## 5. Spike 3: `sing-box 1.13.21` Config, Startup Logs & Rule-Set Tools

1. **Minimal `store_rdrc: true` + `default_domain_resolver: "local-dns"` config (`sing-box check -c <tmp>`):**
   - Exit code `0` (clean, no output).
2. **Negative `store_dns: true` check (`sing-box check -c <tmp>`):**
   - Exit code `1`, `STDERR`:
     ```text
     FATAL[0000] decode config at /var/folders/_n/qv0ypndn0xvgfc1r27chd3240000gn/T/tmpcv6h9fpm.json: experimental.cache_file.store_dns: json: unknown field "store_dns"
     ```
3. **Full blueprint config check (`utun99`, `clash_api`, split `sniff` `500ms`/`100ms`, `process_name` without `.exe`, `rule_set` source JSON):**
   - Exit code `0` (clean, no output).
4. **Non-TUN `sing-box run --disable-color -c <tmp>` startup output:**
   - Logs go to **`STDERR`** (`STDOUT` is empty):
     ```text
     +0400 2026-12-11 00:33:24 INFO network: updated default interface en0, index 11
     +0400 2026-12-11 00:33:24 ERROR network: listen network update: operation not permitted
     +0400 2026-12-11 00:33:24 INFO inbound/socks[socks-in]: tcp server started at 127.0.0.1:56418
     +0400 2026-12-11 00:33:24 INFO sing-box started (0.02s)
     ```
   - Readiness line `+0400 2026-12-11 00:33:24 INFO sing-box started (0.02s)` matches `docs/01` §6.1 (`contains(" sing-box started (")` and prefix ends with `"INFO"`).
   - **Note for `CoreProcess`:** `sing-box` logs to `stderr`, while `xray` logs to `stdout` — `CoreProcess` MUST pipe and observe both `stdout` and `stderr` uniformly.
5. **`sing-box rule-set compile` & `sing-box rule-set decompile`:**
   - Both exited `0` cleanly and round-tripped `{"version": 1, "rules": [{"domain_suffix": ["example.com", "telegram.org"]}]}`.
