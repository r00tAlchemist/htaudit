# htaudit

```
 _     _                 _ _ _
| |__ | |_ __ _ _   _ __| (_) |_
| '_ \| __/ _` | | | / _` | | __|
| | | | || (_| | |_| \__ | | |_
|_| |_|\__\__,_|\__,_|___/_|\__|  v0.1.0
```

**Host Telemetry Auditor** — find out what is watching you on Linux and Windows.

A read-only audit tool for `red team` recon (understand what observes your activity before you escalate) and `blue team` coverage audits (inventory monitoring agents on every endpoint).

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform: Linux | Windows](https://img.shields.io/badge/platform-linux%20%7C%20windows-blue.svg)](#)
[![Native](https://img.shields.io/badge/native-no%20deps-green.svg)](#)

---

![screen-stealth](src/assets/screen_stealth.png)

## Quick start

### Linux — one-liner

```bash
curl -fsSL https://raw.githubusercontent.com/r00tAlchemist/htaudit/main/htaudit.sh | bash
```

With a mode:

```bash
curl -fsSL https://raw.githubusercontent.com/r00tAlchemist/htaudit/main/htaudit.sh | bash -s -- --stealth
curl -fsSL https://raw.githubusercontent.com/r00tAlchemist/htaudit/main/htaudit.sh | sudo bash -s -- --full
```

Or download once and re-run:

```bash
curl -fsSLO https://raw.githubusercontent.com/r00tAlchemist/htaudit/main/htaudit.sh
chmod +x htaudit.sh
./htaudit.sh --stealth
```

### Windows — one-liner (PowerShell 5.1+)

```powershell
iex (irm 'https://raw.githubusercontent.com/r00tAlchemist/htaudit/main/htaudit.ps1')
```

With a mode (parameters need a scriptblock wrapper):

```powershell
& ([scriptblock]::Create((irm 'https://raw.githubusercontent.com/r00tAlchemist/htaudit/main/htaudit.ps1'))) -Stealth
```

Or download once:

```powershell
irm 'https://raw.githubusercontent.com/r00tAlchemist/htaudit/main/htaudit.ps1' -OutFile htaudit.ps1
.\htaudit.ps1 -Stealth
```

> **Note**: piping a remote script straight into `bash` / `iex` is fine for tools you trust, but always inspect the source first when in doubt. `htaudit` is read-only, but the *principle* of running untrusted code is the same regardless.

---

## Modes

All modes are **native** — no `bpftool`, no `ss`, no `systemctl`, no `wmic`, no `Get-CimInstance`. State is read from `/proc`, `/sys`, registry, and the filesystem directly.

| Mode | Linux | Windows |
|---|---|---|
| `--stealth` / `-Stealth` | `/proc` reads only, no `/proc/*/fd` walk, no `/etc/hostname` / `/etc/passwd` reads, no `Running as` / `Hostname` header lines | Same idea: no CIM-backed cmdlets, no `$env:USERDNSDOMAIN`, no identity header |
| `--standard` / `-Standard` (default) | Adds `/proc/net/{tcp,tcp6}` parsing, inode→PID via `/proc/*/fd`, cgroup `cgroup.procs` unit-active checks | Adds `Get-NetTCPConnection`, `Get-WinEvent -ListLog`, Advanced Audit Policy CSV parsing |
| `--full` / `-Full` | Requires root. Same probes, but `/proc/*/fd`, `/sys/fs/bpf`, tracefs become readable to non-self PIDs | Requires Administrator. Same probes, registry deep reads, ETW autologger enumeration |

---

## What it detects

### EDR / Antivirus

**Linux** (~10 products): Microsoft Defender for Endpoint (mdatp), CrowdStrike Falcon, SentinelOne, Sysdig Agent, Wazuh, OSSEC, Kaspersky, ESET, Trend Micro, osquery.

**Windows** (~19 products): Microsoft Defender for Endpoint (Sense), Microsoft Defender Antivirus, CrowdStrike Falcon, SentinelOne, VMware Carbon Black, Cylance, Trellix / McAfee, Trend Micro, Symantec / Broadcom SEP, ESET, Kaspersky, Sophos, Bitdefender, Cybereason, Tanium, Palo Alto Cortex XDR, Elastic Endpoint Agent (Endgame), osquery, F-Secure / WithSecure.

For every product, three independent signals are emitted as separate findings (no count-based aggregation):

| Signal | Severity | Source |
|---|---|---|
| Process running | `HIGH` | `/proc/*/comm` / `[Diagnostics.Process]::GetProcesses()` |
| Service active | `HIGH` | cgroup `cgroup.procs` / `ServiceController` .NET |
| Service installed (stopped) | `MED` | service registry + `ImagePath` |
| Install path present | `MED` | filesystem `Test-Path` |
| Kernel module loaded | `HIGH` | `/proc/modules` |
| Indirect indicator | `LOW` | seccomp filter / Yama ptrace_scope (containers only) |

### SIEM agents & log forwarders

**Linux**: Splunk Universal Forwarder, NXLog, Fluentd / td-agent, Fluent Bit, Logstash, all 7 Elastic Beats (filebeat, auditbeat, metricbeat, packetbeat, heartbeat, winlogbeat, journalbeat), rsyslog `@@host:port` / `omfwd` / `omrelp`, syslog-ng remote destinations, systemd-journald `ForwardTo*=yes`.

**Windows**: Windows Event Forwarding (WEF) — registry `SubscriptionManager`, Windows Event Collector service (`Wecsvc`), WinRM, Splunk Universal Forwarder, NXLog, Winlogbeat, Filebeat, Elastic Agent, Snare for Windows, Kiwi Syslog Server.

### Kernel-side monitoring

**Linux (eBPF)**: Falco, Tetragon (Cilium), Tracee (Aqua), Sysdig Secure, Cilium, Pixie (New Relic), Kindling, Inspektor Gadget, CrowdStrike eBPF probes, bpftrace / BCC tools. Detected via process scan, install paths, kernel module list, `/sys/fs/bpf/` walk, and tracefs `kprobe_events` / `uprobe_events`. **No `bpftool` dependency.**

**Windows (Sysmon + ETW)**: Sysmon process / driver / operational event log, plus ETW autologger sessions registered in `HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\` — flags `DefenderAuditLogger`, `DefenderApiLogger`, `MDIngressLog`, `SysmonSession`, `EtwForSentinelOne`, `CrowdStrike-Falcon-Sensor-Logger`, and similar.

### Audit subsystems

**Linux**: auditd service, `/etc/audit/auditd.conf` (log_format, max_log_file), `/etc/audit/plugins.d/` (au-remote, syslog forwarding), rule count in `/etc/audit/rules.d/*.rules`.

**Windows**: Advanced Audit Policy CSV, ProcessCreation cmdline (4688 with full args), PowerShell ScriptBlockLogging (4104), Module Logging (4103), Transcription, LSA Protection (RunAsPPL), Credential Guard.

### Scheduled jobs / persistence

**Linux**: cron (`/etc/cron.*`, `/etc/crontab`, `/var/spool/cron/*`) + systemd `*.timer` files, scanning for outbound HTTP tools (curl, wget, nc, `/dev/tcp/`) and shell-piped encoded payloads (`base64 -d | sh`).

**Windows**: walks `%SystemRoot%\System32\Tasks\` XML, flags tasks invoking `curl`, `wget`, `Invoke-WebRequest`, `Invoke-RestMethod`, `bitsadmin`, `certutil -urlcache`, `Net.WebClient`, `powershell -enc`, `FromBase64String`.

### Network connections

Established TCP connections to typical SIEM / observability ports — `514`, `601`, `1514`, `1515`, `5044`, `5985`, `5986`, `6514`, `8089`, `9200`, `9243`, `9997`, `24224`, `2003`, `4317`, `4318`.

- Linux: parses `/proc/net/tcp{,tcp6}` directly (no `ss`), inode→PID correlation via `/proc/*/fd`.
- Windows: `Get-NetTCPConnection -State Established` + `OwningProcess` → exe path.

### Cloud telemetry agents

AWS CloudWatch Agent, Azure Monitor Agent (AMA) / OMS / MMA, Google Cloud Ops Agent, Datadog Agent, New Relic Infrastructure, OpenTelemetry Collector / Splunk OTel Collector.

### Context (informational)

Linux: container vs host (Docker / containerd / Kubernetes / Podman / LXC / CRI-O), PID namespace isolation, effective capabilities (`CAP_SYS_ADMIN` / `NET_ADMIN` / `BPF` / `PERFMON` / `SYS_PTRACE`), seccomp mode, `/sys/fs/bpf` and debugfs mount state.

Windows: VM detection (VirtualBox / VMware / Hyper-V / QEMU / Parallels), domain membership, PowerShell language mode, AMSI providers registered, AppLocker / WDAC presence, Defender realtime state, OS build.

---

## Example: Windows 10 with Defender + Winlogbeat / Filebeat installed

Real run on a Windows 10 Home VM. Defender is active by default; Winlogbeat and Filebeat were dropped in manually as a ZIP install (registered as Windows services but never started) to demonstrate the *installed-but-stopped* signal — these are flagged `MED` with the registered `ImagePath`, so the operator sees exactly where the binary lives even when our standard `InstallPaths` list would miss the non-standard `%USERPROFILE%\Downloads\…` location.

```text
═══ CLASSIC AGENTS ═════════════════════════════════════════

[HIGH]   Microsoft Defender Antivirus: process running
         ├─ PID:     2200
         ├─ Exe:     (no module access)
         └─ Comm:    MsMpEng.exe
[HIGH]   Microsoft Defender Antivirus: process running
         ├─ PID:     4216
         ├─ Exe:     (no module access)
         └─ Comm:    NisSrv.exe
[MED]    Microsoft Defender Antivirus: install path present
         └─ Path:    C:\Program Files\Windows Defender
[HIGH]   Microsoft Defender Antivirus: service running
         ├─ Service: WinDefend
         └─ Image:   "C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26030.3011-0\MsMpEng.exe"
[HIGH]   Microsoft Defender Antivirus: service running
         ├─ Service: WdNisSvc
         └─ Image:   "C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26030.3011-0\NisSrv.exe"

═══ LOG FORWARDING ═════════════════════════════════════════

[HIGH]   Windows Event Collector service running
         └─ Service: Wecsvc (collector role — this machine RECEIVES events)
[MED]    Elastic Winlogbeat: service installed (not running)
         ├─ Service: winlogbeat
         ├─ Status:  Stopped
         └─ Image:   "C:\Users\admin\Downloads\Winlogbeat-master\…\winlogbeat.exe" -c "…\winlogbeat.yml" -path.home "…"
[MED]    Elastic Filebeat: service installed (not running)
         ├─ Service: filebeat
         ├─ Status:  Stopped
         └─ Image:   "C:\Users\admin\Downloads\Filebeat-master\…\filebeat.exe" -c "…\filebeat.yml" -path.home "…"

═══ SYSMON / ETW MONITORING ════════════════════════════════

[MED]    ETW autologger session: DefenderApiLogger
         └─ Reg:     HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\DefenderApiLogger
[MED]    ETW autologger session: DefenderAuditLogger
         └─ Reg:     HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\DefenderAuditLogger
```

Three independent signal types per product (process / install path / service), each at its own inherent severity — no count-based "confidence score". Operator decides.

---

## OPSEC notes

`htaudit` is designed for the operator who does NOT want their audit itself to look like recon. In `--stealth`:

- **No identity reveal** — no `whoami` / `id` / `hostname` / `getent` / `Get-CimInstance Win32_ComputerSystem` execs, and no reads of `/etc/hostname` / `/etc/passwd` / `$env:USERDNSDOMAIN`. The `Running as` / `Hostname` header lines are gated off entirely.
- **No CIM / WMI** — `Get-NetTCPConnection`, `Get-WinEvent -ListLog`, `Get-Service` are all skipped (they go through WMI providers which are heavily logged by Sysmon Event IDs 19/20/21).
- **No `bpftool` / `ss` / `systemctl` / `auditctl` / `crontab` / `wmic` / `netstat`** — anywhere, in any mode. These are common detection triggers.
- **No active network probes** — no curl, no nc, no DNS lookups. Existing connections only.
- **No filesystem writes** — `set -o noclobber` on Linux; no Set-*-style cmdlets on Windows.

Outputs are plain text, no ANSI colors, no JSON / XML / CSV — pipe-friendly for ad-hoc analysis.

---

## Limitations

- **Agent signatures are based on vendor documentation and public sources.** Process names, service names, and install paths drift between vendor releases. Detection has been **validated against Microsoft Defender** in CI; other product signatures are best-effort. PRs with verified signatures from real installs are welcome.
- **Linux process names are truncated to 15 chars in `/proc/PID/comm`.** Long names (e.g. `CybereasonRansomwareProtection`) need regex tuning if they end up clipped — current patterns assume the kernel's truncation point.
- **Windows PS 5.1 only** has been verified. PS 7 should work but is untested. Older PS versions are not supported.
- **Container detection** is best-effort. Unusual host configurations (root overlay on bare metal, custom init systems) may produce false positives or negatives.
- **Sysmon ETW autologger enumeration requires Administrator on Windows.** Without elevation, `htaudit` reports the limitation explicitly rather than silently saying "nothing found".
- **Read-only.** `htaudit` never writes to the host, never sends data anywhere, never installs anything. If you need persistent reporting, redirect stdout: `./htaudit.sh > report.txt`.

---

## Contributing

Three high-leverage areas:

1. **Agent signatures** — if a product you have installed isn't detected, open an issue with the process name (`/proc/PID/comm` on Linux, `Get-Process` output on Windows), service name, and install path. PRs with the corresponding `report_agent` / `Test-Agent` block are even better.
2. **Container runtime detection** — non-Docker, non-Kubernetes, non-Podman, non-LXC environments (Firecracker, Kata, gVisor, BSD jails, …). Add the cgroup or `/proc/1/cgroup` signature.
3. **ETW autologger watch list** — Windows EDRs ship new logger session names with each release. The `$watch` array in `Find-Sysmon` is the place to extend.

PRs should keep the script self-contained — single file, no new external dependencies, no extra modules. PSScriptAnalyzer (Windows) and `bash -n` + manual review (Linux) should pass clean.

---

## File layout

```
htaudit/
├── htaudit.sh           # Linux (POSIX-ish bash, 1600+ lines, no external deps)
├── htaudit.ps1          # Windows (PowerShell 5.1+, ~1100 lines, no modules)
├── LICENSE              # MIT
└── README.md            # this file
```

---

## License

MIT — see [`LICENSE`](LICENSE).

---

<sub>Suggested GitHub Topics for discoverability: `security`, `defensive-security`, `red-team`, `blue-team`, `edr`, `edr-detection`, `siem`, `siem-agents`, `linux-security`, `windows-security`, `ebpf`, `ebpf-detection`, `falco`, `tetragon`, `tracee`, `sysmon`, `sysmon-detection`, `wef`, `windows-event-forwarding`, `auditd`, `crowdstrike`, `sentinelone`, `defender`, `cybersecurity`, `recon`, `osint`, `host-audit`, `telemetry`.</sub>
