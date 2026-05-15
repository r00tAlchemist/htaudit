#!/usr/bin/env bash
#
# htaudit.sh — Linux host telemetry auditor
#
# Part of the htaudit project (Phase 2 — Linux).
#
# Read-only audit utility. Enumerates SIEM agents, log forwarders, auditd,
# eBPF-based monitoring, scheduled jobs, cloud telemetry agents, and active
# outbound connections to typical SIEM ports. Designed for red team recon
# (understand what observes your activity before escalation) and blue team
# inventory (audit monitoring coverage).
#
# Genre reference: linpeas.sh. One self-contained file, bash + coreutils
# only, no external dependencies, no network egress, no system mutation,
# plain text output, no ANSI colors.
#
# Usage:
#   ./htaudit.sh [OPTIONS]
#   curl -fsSL https://.../htaudit.sh | bash
#   curl -fsSL https://.../htaudit.sh | bash -s -- --mode stealth
#

set -o nounset
set -o pipefail
set -o noclobber

# ═════════════════════════════════════════════════════════════════════════
# Constants
# ═════════════════════════════════════════════════════════════════════════

readonly HTAUDIT_VERSION='0.1.0'
readonly HTAUDIT_PLATFORM='linux'

readonly MODE_STEALTH='stealth'
readonly MODE_STANDARD='standard'
readonly MODE_FULL='full'

# Detector slugs (also the order in which they run)
readonly ALL_DETECTORS='classic_agents syslog_forwarding auditd ebpf_monitoring scheduled_jobs network_conns cloud_agents'

# Capability bit numbers (subset we care about, from linux/capability.h)
readonly CAP_SYS_PTRACE_BIT=19
readonly CAP_NET_ADMIN_BIT=12
readonly CAP_SYS_ADMIN_BIT=21
readonly CAP_PERFMON_BIT=38
readonly CAP_BPF_BIT=39

# SIEM / observability ports we flag in network_conns. Kept as a readable
# constant for documentation; the live check lives in is_siem_port().
readonly SIEM_PORTS='514 601 1514 1515 5044 5985 5986 6514 8089 9200 9243 9997 24224 2003 4317 4318'

# Section header width
readonly SECTION_WIDTH=60

# ═════════════════════════════════════════════════════════════════════════
# Runtime configuration (mutable via params)
# ═════════════════════════════════════════════════════════════════════════

MODE="$MODE_STANDARD"

# ═════════════════════════════════════════════════════════════════════════
# Context state (populated by detect_environment / detect_capabilities)
# ═════════════════════════════════════════════════════════════════════════

CTX_ENV='host'                  # 'host' or 'container'
CTX_RUNTIME='none'              # docker | containerd | kubernetes | podman | lxc | none
CTX_INIT_COMM='unknown'
CTX_PID_NS_ISOLATED='unknown'
CTX_CAP_EFF_HEX='0'
CTX_CAP_SYS_ADMIN='no'
CTX_CAP_BPF='no'
CTX_CAP_NET_ADMIN='no'
CTX_CAP_PERFMON='no'
CTX_CAP_SYS_PTRACE='no'
CTX_SECCOMP_MODE='disabled'     # disabled | strict | filter
CTX_BPF_MOUNT='no'
CTX_DEBUGFS_MOUNT='no'
CTX_HOST_PROC='no'

# ═════════════════════════════════════════════════════════════════════════
# Banner
# ═════════════════════════════════════════════════════════════════════════

print_banner() {
    printf '%s\n' " _     _                 _ _ _"
    printf '%s\n' "| |__ | |_ __ _ _   _ __| (_) |_"
    printf '%s\n' "| '_ \\| __/ _\` | | | / _\` | | __|"
    printf '%s\n' "| | | | || (_| | |_| \\__ | | |_"
    printf '%s\n' "|_| |_|\\__\\__,_|\\__,_|___/_|\\__|  v${HTAUDIT_VERSION} (${HTAUDIT_PLATFORM})"
    printf '\n'
    printf '   Host Telemetry Auditor — defensive recon tool\n'
    printf '\n'
}

# ═════════════════════════════════════════════════════════════════════════
# Output helpers
# ═════════════════════════════════════════════════════════════════════════

print_info() {
    printf '[i] %s\n' "$1"
}

print_warn() {
    printf '[!] %s\n' "$1"
}

print_dbg() {
    # Debug output is opt-in via the HTAUDIT_DEBUG env var to keep the CLI
    # surface minimal (no --verbose flag).
    [ -n "${HTAUDIT_DEBUG:-}" ] || return 0
    printf '[v] %s\n' "$1" >&2
}

# Render a section header: "═══ NAME ═════════════…" padded to SECTION_WIDTH.
print_section() {
    local name="$1"
    local consumed=$(( 4 + ${#name} + 1 ))   # "═══ " + name + " "
    local fill_len=$(( SECTION_WIDTH - consumed ))
    [ "$fill_len" -lt 0 ] && fill_len=0
    local fill=''
    local i=0
    while [ "$i" -lt "$fill_len" ]; do
        fill="${fill}═"
        i=$(( i + 1 ))
    done
    printf '\n═══ %s %s\n\n' "$name" "$fill"
}

# print_finding <SEV> <title> [evidence_line ...]
#
# Renders:
#   [SEV]    title
#            ├─ evidence_1
#            └─ evidence_N
#
# Pads severity tag to 9 chars so titles line up with the tree column.
print_finding() {
    local sev="$1"
    local title="$2"
    shift 2

    local pad
    case "$sev" in
        HIGH) pad='   ' ;;   # 3 spaces  -> "[HIGH]   " = 9 chars
        MED)  pad='    ' ;;  # 4 spaces  -> "[MED]    " = 9 chars
        LOW)  pad='    ' ;;  # 4 spaces  -> "[LOW]    " = 9 chars
        *)    pad='    ' ;;
    esac

    printf '[%s]%s%s\n' "$sev" "$pad" "$title"

    local n=$#
    local i=1
    local connector
    local line
    for line in "$@"; do
        if [ "$i" -eq "$n" ]; then
            connector='└─'
        else
            connector='├─'
        fi
        printf '         %s %s\n' "$connector" "$line"
        i=$(( i + 1 ))
    done
}

# ═════════════════════════════════════════════════════════════════════════
# Predicate helpers
# ═════════════════════════════════════════════════════════════════════════

# Native /proc/self/status reader. Reads the real UID from the "Uid:" line.
# /proc/self is implicit per-process state — every program touches it; the
# read does not fingerprint us the way `id` / `whoami` execs do.
get_self_uid() {
    local line uid
    if [ -r /proc/self/status ]; then
        while IFS= read -r line; do
            case "$line" in
                Uid:*)
                    uid="${line#Uid:}"
                    uid="${uid#"${uid%%[![:space:]]*}"}"
                    uid="${uid%%[[:space:]]*}"
                    printf '%s' "$uid"
                    return 0
                    ;;
            esac
        done < /proc/self/status
    fi
    printf '0'
}

# Look up username for a given UID by parsing /etc/passwd line-by-line.
# CAUTION: /etc/passwd reads can show up in user-enumeration detection rules.
# Callers must gate this behind a non-stealth check.
get_username_for_uid() {
    local target_uid="$1"
    local user u
    if [ -r /etc/passwd ]; then
        while IFS=: read -r user _ u _; do
            if [ "$u" = "$target_uid" ]; then
                printf '%s' "$user"
                return 0
            fi
        done < /etc/passwd
    fi
    printf '?'
}

# Read /etc/hostname directly. Skip in stealth — even this file read shows
# up in host-fingerprinting detection rules.
get_hostname_native() {
    local hn=''
    if [ -r /etc/hostname ]; then
        read -r hn < /etc/hostname 2>/dev/null || hn=''
    fi
    printf '%s' "${hn:-unknown}"
}

# True if our real UID is 0. Uses /proc/self/status, no exec.
is_root() {
    [ "$(get_self_uid)" = '0' ]
}

has_command() {
    command -v "$1" >/dev/null 2>&1
}

is_stealth() {
    [ "$MODE" = "$MODE_STEALTH" ]
}

is_standard_or_higher() {
    [ "$MODE" = "$MODE_STANDARD" ] || [ "$MODE" = "$MODE_FULL" ]
}

is_full() {
    [ "$MODE" = "$MODE_FULL" ]
}

is_in_container() {
    [ "$CTX_ENV" = 'container' ]
}

# Comma-list contains element (POSIX-style)
list_contains() {
    local list="$1"
    local needle="$2"
    case ",${list}," in
        *,"${needle}",*) return 0 ;;
    esac
    return 1
}

# ═════════════════════════════════════════════════════════════════════════
# /proc-based primitives
# ═════════════════════════════════════════════════════════════════════════

# Find PIDs whose /proc/PID/comm matches a regex.
# Output: one PID per line (may be empty).
# This avoids relying on `ps` so it works in stealth mode.
pids_by_comm_regex() {
    local regex="$1"
    local pid_dir
    local comm
    for pid_dir in /proc/[0-9]*; do
        [ -r "$pid_dir/comm" ] || continue
        # `read -r` is fast and avoids subshells.
        if read -r comm < "$pid_dir/comm" 2>/dev/null; then
            if printf '%s' "$comm" | grep -Eq "$regex"; then
                printf '%s\n' "${pid_dir##*/}"
            fi
        fi
    done
}

# Return the command line of a PID with NULs replaced by spaces.
cmdline_of() {
    local pid="$1"
    [ -r "/proc/${pid}/cmdline" ] || return 1
    tr '\0' ' ' < "/proc/${pid}/cmdline"
    printf '\n'
}

# Return the kernel-level comm (truncated process name) of a PID.
comm_of() {
    local pid="$1"
    [ -r "/proc/${pid}/comm" ] || { printf 'unknown\n'; return; }
    local c=''
    read -r c < "/proc/${pid}/comm" 2>/dev/null || c='unknown'
    printf '%s\n' "${c:-unknown}"
}

# Return the resolved exe path of a PID (best-effort).
exe_of() {
    local pid="$1"
    local link
    link=$(readlink "/proc/${pid}/exe" 2>/dev/null) || return 1
    [ -n "$link" ] || return 1
    printf '%s\n' "$link"
}

# True if a systemd service unit has at least one process attached.
# Native — no `systemctl` dependency. We probe well-known cgroup paths:
#   cgroup v2 unified:  /sys/fs/cgroup/system.slice/<unit>/cgroup.procs
#   cgroup v1:          /sys/fs/cgroup/systemd/system.slice/<unit>/cgroup.procs
# If `cgroup.procs` is readable and contains any PID, the unit is active.
# cgroup pseudo-files always report size 0, so we must actually read them
# instead of using `test -s`.
service_is_active() {
    local unit="$1"
    is_stealth && return 1

    # Normalize: append .service if no recognized suffix.
    case "$unit" in
        *.service|*.socket|*.timer|*.target|*.mount|*.scope) ;;
        *) unit="${unit}.service" ;;
    esac

    local cg first
    for cg in \
        "/sys/fs/cgroup/system.slice/${unit}/cgroup.procs" \
        "/sys/fs/cgroup/systemd/system.slice/${unit}/cgroup.procs"
    do
        [ -r "$cg" ] || continue
        first=''
        read -r first < "$cg" 2>/dev/null || true
        [ -n "${first:-}" ] && return 0
    done
    return 1
}

# ═════════════════════════════════════════════════════════════════════════
# Context Detection
# ═════════════════════════════════════════════════════════════════════════

detect_environment() {
    print_dbg 'detecting environment (host vs container)'

    local in_container=0
    local runtime='none'

    # Explicit markers.
    if [ -f /.dockerenv ]; then
        in_container=1
        runtime='docker'
    fi
    if [ -f /run/.containerenv ]; then
        in_container=1
        [ "$runtime" = 'none' ] && runtime='podman'
    fi

    # cgroup hints (works both for v1 and v2).
    if [ -r /proc/1/cgroup ]; then
        if grep -qaE 'docker|kubepods|lxc|containerd|crio|libpod' /proc/1/cgroup; then
            in_container=1
            if grep -qa 'kubepods' /proc/1/cgroup; then
                runtime='kubernetes'
            elif grep -qa 'containerd' /proc/1/cgroup; then
                [ "$runtime" = 'none' ] && runtime='containerd'
            elif grep -qa 'docker' /proc/1/cgroup; then
                [ "$runtime" = 'none' ] && runtime='docker'
            elif grep -qa 'libpod' /proc/1/cgroup; then
                [ "$runtime" = 'none' ] && runtime='podman'
            elif grep -qa 'lxc' /proc/1/cgroup; then
                [ "$runtime" = 'none' ] && runtime='lxc'
            elif grep -qa 'crio' /proc/1/cgroup; then
                [ "$runtime" = 'none' ] && runtime='cri-o'
            fi
        fi
    fi

    # Kubernetes is also strongly signalled by this env var.
    if [ -n "${KUBERNETES_SERVICE_HOST:-}" ]; then
        in_container=1
        runtime='kubernetes'
    fi

    # PID 1 sanity: on real hosts it is systemd/init/openrc-init.
    local init_comm='unknown'
    if [ -r /proc/1/comm ]; then
        read -r init_comm < /proc/1/comm 2>/dev/null || init_comm='unknown'
    fi
    CTX_INIT_COMM="$init_comm"

    case "$init_comm" in
        systemd|init|openrc-init|runit|s6-svscan)
            : ;;  # plausible host init
        *)
            # Anything else inside PID 1 strongly suggests a container.
            in_container=1
            ;;
    esac

    # overlayfs as the root mount strongly implies a container.
    # /proc/self/mountinfo line format (man 5 proc):
    #   <id> <par> <maj>:<min> <root> <mp> <opts> <optional fields> - <fst> <src> <super-opts>
    # Optional fields between $6 and ' - ' make column counting unreliable,
    # so we split on the ' - ' separator: $5 of the left half is the mount
    # point, $1 of the right half is the filesystem type. We only flag a
    # container when the ROOT mount itself is overlay — bare 'overlay
    # anywhere' is too aggressive (Mint, Ubuntu, etc. mount various overlay
    # FS for snap / flatpak / systemd unit credentials on the host).
    if [ -r /proc/self/mountinfo ]; then
        if awk -F' - ' '
            NF >= 2 {
                split($1, a, " ")
                split($2, b, " ")
                if (a[5] == "/" && b[1] == "overlay") { found = 1; exit }
            }
            END { exit !found }
        ' /proc/self/mountinfo 2>/dev/null; then
            in_container=1
        fi
    fi

    if [ "$in_container" -eq 1 ]; then
        CTX_ENV='container'
        CTX_RUNTIME="$runtime"
    else
        CTX_ENV='host'
        CTX_RUNTIME='none'
    fi

    # PID namespace isolation heuristic: count visible PIDs vs init.
    # On a host you see hundreds of PIDs; in a pod often a handful.
    local pid_count=0
    if [ -d /proc ]; then
        # /proc/[0-9]*/comm globbing — fast, no fork.
        local p
        for p in /proc/[0-9]*; do
            [ -d "$p" ] && pid_count=$(( pid_count + 1 ))
            [ "$pid_count" -gt 30 ] && break
        done
    fi
    if [ "$pid_count" -le 10 ] && is_in_container; then
        CTX_PID_NS_ISOLATED='yes'
    elif is_in_container; then
        CTX_PID_NS_ISOLATED='no'   # we can see host PIDs
    else
        CTX_PID_NS_ISOLATED='n/a'
    fi
}

# Decode CapEff bitmap and populate CTX_CAP_* flags.
# CapEff is rendered as a hex string in /proc/self/status. Bits map to
# capability numbers (CAP_SYS_ADMIN=21, CAP_BPF=39, …). For bits <= 30 a
# 32-bit signed shift would suffice, but CAP_BPF=39 and CAP_PERFMON=38
# require us to manipulate the high half.
cap_has_bit() {
    local hex="$1"
    local bit="$2"

    # Bash arithmetic is 64-bit on practically every platform we target,
    # so a direct (( … & (1 << bit) )) works once we strip 0x.
    local stripped="${hex#0x}"
    # Strip leading zeroes (printf %d won't accept giant unprefixed hex
    # in some builds; use 0x form).
    if (( (0x${stripped} >> bit) & 1 )); then
        return 0
    fi
    return 1
}

detect_capabilities() {
    print_dbg 'detecting capabilities, seccomp, mounts'

    local cap_eff='0'
    local seccomp_val=0

    if [ -r /proc/self/status ]; then
        local line
        while IFS= read -r line; do
            case "$line" in
                CapEff:*)
                    cap_eff="${line#CapEff:}"
                    cap_eff="${cap_eff#"${cap_eff%%[![:space:]]*}"}"   # ltrim
                    ;;
                Seccomp:*)
                    seccomp_val="${line#Seccomp:}"
                    seccomp_val="${seccomp_val#"${seccomp_val%%[![:space:]]*}"}"
                    ;;
            esac
        done < /proc/self/status
    fi
    CTX_CAP_EFF_HEX="$cap_eff"

    if cap_has_bit "$cap_eff" "$CAP_SYS_ADMIN_BIT"; then CTX_CAP_SYS_ADMIN='yes'; fi
    if cap_has_bit "$cap_eff" "$CAP_NET_ADMIN_BIT"; then CTX_CAP_NET_ADMIN='yes'; fi
    if cap_has_bit "$cap_eff" "$CAP_BPF_BIT"; then CTX_CAP_BPF='yes'; fi
    if cap_has_bit "$cap_eff" "$CAP_PERFMON_BIT"; then CTX_CAP_PERFMON='yes'; fi
    if cap_has_bit "$cap_eff" "$CAP_SYS_PTRACE_BIT"; then CTX_CAP_SYS_PTRACE='yes'; fi

    case "$seccomp_val" in
        0) CTX_SECCOMP_MODE='disabled' ;;
        1) CTX_SECCOMP_MODE='strict' ;;
        2) CTX_SECCOMP_MODE='filter' ;;
        *) CTX_SECCOMP_MODE="unknown($seccomp_val)" ;;
    esac

    # Mount points of interest.
    if [ -d /sys/fs/bpf ]; then
        if grep -qa ' /sys/fs/bpf ' /proc/self/mountinfo 2>/dev/null; then
            CTX_BPF_MOUNT='yes'
        fi
    fi
    if [ -d /sys/kernel/debug ]; then
        if grep -qa ' /sys/kernel/debug ' /proc/self/mountinfo 2>/dev/null; then
            CTX_DEBUGFS_MOUNT='yes'
        fi
    fi
    if [ -d /proc/1/root ] && [ -r /proc/1/root ]; then
        CTX_HOST_PROC='yes'
    fi
}

print_context() {
    print_section 'CONTEXT'

    local env_line="$CTX_ENV"
    if is_in_container; then
        env_line="container (runtime: ${CTX_RUNTIME})"
    fi
    print_info "Environment:        ${env_line}"
    print_info "Init (PID 1):       ${CTX_INIT_COMM}"
    print_info "PID namespace:      ${CTX_PID_NS_ISOLATED}"

    local cap_summary='none of interest'
    local caps=''
    [ "$CTX_CAP_SYS_ADMIN"  = 'yes' ] && caps="${caps}CAP_SYS_ADMIN "
    [ "$CTX_CAP_NET_ADMIN"  = 'yes' ] && caps="${caps}CAP_NET_ADMIN "
    [ "$CTX_CAP_BPF"        = 'yes' ] && caps="${caps}CAP_BPF "
    [ "$CTX_CAP_PERFMON"    = 'yes' ] && caps="${caps}CAP_PERFMON "
    [ "$CTX_CAP_SYS_PTRACE" = 'yes' ] && caps="${caps}CAP_SYS_PTRACE "
    [ -n "$caps" ] && cap_summary="${caps% }"
    print_info "Capabilities (eff): ${cap_summary} (CapEff=${CTX_CAP_EFF_HEX})"

    print_info "Seccomp:            ${CTX_SECCOMP_MODE}"
    print_info "/sys/fs/bpf:        $( [ "$CTX_BPF_MOUNT" = 'yes' ] && printf 'mounted' || printf 'not mounted' )"
    print_info "debugfs:            $( [ "$CTX_DEBUGFS_MOUNT" = 'yes' ] && printf 'mounted' || printf 'not mounted' )"

    # Warnings about reduced visibility.
    if is_in_container && [ "$CTX_CAP_BPF" != 'yes' ] && [ "$CTX_CAP_SYS_ADMIN" != 'yes' ]; then
        print_warn 'eBPF detection will be limited to indirect indicators'
    fi
    if is_in_container && [ "$CTX_PID_NS_ISOLATED" = 'yes' ]; then
        print_warn 'PID namespace isolated — cannot see host processes'
    fi
}

# ═════════════════════════════════════════════════════════════════════════
# detect_classic_agents
# ═════════════════════════════════════════════════════════════════════════

# Helper: emit ONE finding PER SIGNAL (no aggregation, no count-based scoring).
# Each signal type has its own inherent severity:
#   running process / loaded kernel module / active service → HIGH (it's live now)
#   install path / config file → MED (installed, may be inactive leftover)
#
# Args:
#   name           — product name
#   pids           — newline-separated PIDs (may be empty)
#   path_hits      — newline-separated existing paths (may be empty)
#   svc_active     — yes|no  (best-effort, from cgroup probe)
#
# Returns 0 if at least one finding was emitted, 1 otherwise. Callers use
# the return code to track per-detector "anything-detected" state instead
# of going through a global tally.
report_agent() {
    local name="$1"
    local pids="$2"
    local path_hits="$3"
    local svc_active="$4"

    local emitted=0

    # ─── Process running → HIGH ───────────────────────────────
    if [ -n "$pids" ]; then
        local pid
        for pid in $pids; do
            local exe comm
            exe=$(exe_of "$pid")
            [ -z "$exe" ] && exe='(no exe link)'
            comm=$(comm_of "$pid")
            print_finding 'HIGH' "${name}: process running" \
                "PID:     ${pid}" \
                "Exe:     ${exe}" \
                "Comm:    ${comm}"
            emitted=1
        done
    fi

    # ─── Install / config path present → MED ──────────────────
    if [ -n "$path_hits" ]; then
        local p
        for p in $path_hits; do
            print_finding 'MED' "${name}: install path present" \
                "Path:    ${p}"
            emitted=1
        done
    fi

    # ─── systemd unit reported active → HIGH ──────────────────
    if [ "$svc_active" = 'yes' ]; then
        print_finding 'HIGH' "${name}: systemd unit active" \
            "Source:  cgroup.procs has PIDs (system.slice)"
        emitted=1
    fi

    [ "$emitted" -eq 1 ] && return 0
    return 1
}

# Return existing paths from a space-separated list of candidates.
existing_paths() {
    local p
    local out=''
    for p in "$@"; do
        if [ -e "$p" ]; then
            if [ -z "$out" ]; then
                out="$p"
            else
                out="${out}
${p}"
            fi
        fi
    done
    printf '%s' "$out"
}

detect_classic_agents() {
    print_section 'CLASSIC AGENTS'

    local pids paths svc
    local any=0
    local wazuh_seen=0

    # ─── Wazuh ────────────────────────────────────────────────
    pids=$(pids_by_comm_regex '^wazuh-')
    paths=$(existing_paths /var/ossec /etc/wazuh-agent /var/ossec/etc/ossec.conf)
    svc='no'
    service_is_active wazuh-agent && svc='yes'
    service_is_active wazuh-agentd && svc='yes'
    if report_agent 'Wazuh Agent' "$pids" "$paths" "$svc"; then
        any=1
        wazuh_seen=1
    fi

    # ─── OSSEC (Wazuh's ancestor; same path tree) ─────────────
    # Only flag if wazuh-specific files were absent but ossec-specific present.
    pids=$(pids_by_comm_regex '^ossec-')
    paths=$(existing_paths /var/ossec/bin/ossec-agentd)
    svc='no'
    service_is_active ossec && svc='yes'
    if [ "$wazuh_seen" -eq 0 ] && { [ -n "$pids" ] || [ -n "$paths" ]; }; then
        report_agent 'OSSEC Agent' "$pids" "$paths" "$svc" && any=1
    fi

    # ─── Splunk Universal Forwarder ───────────────────────────
    pids=$(pids_by_comm_regex '^splunkd$')
    paths=$(existing_paths /opt/splunkforwarder /opt/splunkforwarder/etc)
    svc='no'
    service_is_active SplunkForwarder && svc='yes'
    service_is_active splunk && svc='yes'
    report_agent 'Splunk Universal Forwarder' "$pids" "$paths" "$svc" && any=1

    # ─── Elastic Beats family ─────────────────────────────────
    local beat
    for beat in filebeat auditbeat metricbeat packetbeat heartbeat winlogbeat journalbeat; do
        pids=$(pids_by_comm_regex "^${beat}$")
        paths=$(existing_paths "/etc/${beat}" "/etc/${beat}/${beat}.yml" "/usr/share/${beat}")
        svc='no'
        service_is_active "$beat" && svc='yes'
        report_agent "Elastic ${beat^}" "$pids" "$paths" "$svc" && any=1
    done

    # ─── Fluentd / Fluent Bit / td-agent ──────────────────────
    pids=$(pids_by_comm_regex '^(fluentd|td-agent|ruby)$')
    paths=$(existing_paths /etc/fluentd /etc/td-agent /opt/td-agent)
    svc='no'
    service_is_active td-agent && svc='yes'
    service_is_active fluentd && svc='yes'
    if [ -n "$paths" ] || [ "$svc" = 'yes' ]; then
        report_agent 'Fluentd / td-agent' "$pids" "$paths" "$svc" && any=1
    fi
    pids=$(pids_by_comm_regex '^fluent-bit$')
    paths=$(existing_paths /etc/fluent-bit /opt/fluent-bit)
    svc='no'
    service_is_active fluent-bit && svc='yes'
    report_agent 'Fluent Bit' "$pids" "$paths" "$svc" && any=1

    # ─── Logstash ─────────────────────────────────────────────
    pids=$(pids_by_comm_regex '^(logstash|java)$')
    # 'java' is too generic to count alone; require path or service.
    paths=$(existing_paths /etc/logstash /usr/share/logstash)
    svc='no'
    service_is_active logstash && svc='yes'
    if [ -n "$paths" ] || [ "$svc" = 'yes' ]; then
        # Filter PIDs: only those whose cmdline mentions logstash.
        local lp filtered=''
        for lp in $pids; do
            if cmdline_of "$lp" | grep -q 'logstash'; then
                filtered="${filtered}${lp}
"
            fi
        done
        report_agent 'Logstash' "$filtered" "$paths" "$svc" && any=1
    fi

    # ─── CrowdStrike Falcon Sensor ────────────────────────────
    pids=$(pids_by_comm_regex '^falcon-sensor$')
    paths=$(existing_paths /opt/CrowdStrike /opt/CrowdStrike/falconctl)
    svc='no'
    service_is_active falcon-sensor && svc='yes'
    report_agent 'CrowdStrike Falcon Sensor' "$pids" "$paths" "$svc" && any=1

    # ─── Microsoft Defender for Endpoint (mdatp) ──────────────
    pids=$(pids_by_comm_regex '^(mdatp|wdavdaemon)$')
    paths=$(existing_paths /opt/microsoft/mdatp /etc/opt/microsoft/mdatp)
    svc='no'
    service_is_active mdatp && svc='yes'
    report_agent 'Microsoft Defender for Endpoint' "$pids" "$paths" "$svc" && any=1

    # ─── SentinelOne ──────────────────────────────────────────
    pids=$(pids_by_comm_regex '^(sentinelone|sentineld|sentinelagent)$')
    paths=$(existing_paths /opt/sentinelone /opt/sentinelone/configuration)
    svc='no'
    service_is_active sentinelone && svc='yes'
    report_agent 'SentinelOne' "$pids" "$paths" "$svc" && any=1

    # ─── Sysdig Agent / Secure ────────────────────────────────
    pids=$(pids_by_comm_regex '^(dragent|sysdig)$')
    paths=$(existing_paths /opt/draios /etc/draios)
    svc='no'
    service_is_active dragent && svc='yes'
    report_agent 'Sysdig Agent' "$pids" "$paths" "$svc" && any=1

    # ─── Kaspersky Endpoint Security for Linux ────────────────
    pids=$(pids_by_comm_regex '^(kesl|klnagent)$')
    paths=$(existing_paths /opt/kaspersky /var/opt/kaspersky)
    svc='no'
    service_is_active kesl && svc='yes'
    service_is_active klnagent && svc='yes'
    report_agent 'Kaspersky Endpoint Security' "$pids" "$paths" "$svc" && any=1

    # ─── osquery / fleet ─────────────────────────────────────
    pids=$(pids_by_comm_regex '^osqueryd$')
    paths=$(existing_paths /etc/osquery /var/osquery /opt/osquery)
    svc='no'
    service_is_active osqueryd && svc='yes'
    report_agent 'osquery (osqueryd)' "$pids" "$paths" "$svc" && any=1

    # ─── NXLog ────────────────────────────────────────────────
    pids=$(pids_by_comm_regex '^nxlog$')
    paths=$(existing_paths /etc/nxlog /opt/nxlog)
    svc='no'
    service_is_active nxlog && svc='yes'
    report_agent 'NXLog' "$pids" "$paths" "$svc" && any=1

    # ─── Trend Micro Deep Security / Vision One ───────────────
    pids=$(pids_by_comm_regex '^(ds_agent|dsa|tmccsf)$')
    paths=$(existing_paths /opt/ds_agent /opt/trendmicro)
    svc='no'
    service_is_active ds_agent && svc='yes'
    report_agent 'Trend Micro Endpoint Agent' "$pids" "$paths" "$svc" && any=1

    # ─── ESET ELS / Endpoint ─────────────────────────────────
    pids=$(pids_by_comm_regex '^(esets|esets_daemon)$')
    paths=$(existing_paths /opt/eset /var/opt/eset)
    svc='no'
    service_is_active esets && svc='yes'
    report_agent 'ESET Endpoint' "$pids" "$paths" "$svc" && any=1

    [ "$any" -eq 0 ] && print_info 'No classic agents detected.'
}

# ═════════════════════════════════════════════════════════════════════════
# detect_syslog_forwarding
# ═════════════════════════════════════════════════════════════════════════

detect_syslog_forwarding() {
    print_section 'SYSLOG FORWARDING'

    local found=0

    # ─── rsyslog ──────────────────────────────────────────────
    if [ -r /etc/rsyslog.conf ] || [ -d /etc/rsyslog.d ]; then
        local rsyslog_targets=''
        # Forms we look for:
        #   *.*  @host:514         (UDP)
        #   *.*  @@host:514        (TCP)
        #   action(type="omfwd" target="host" port="514" protocol="tcp")
        local f
        for f in /etc/rsyslog.conf /etc/rsyslog.d/*.conf; do
            [ -r "$f" ] || continue
            # @-target lines.
            local line
            while IFS= read -r line; do
                # Strip leading whitespace.
                line="${line#"${line%%[![:space:]]*}"}"
                case "$line" in
                    \#*|'') continue ;;
                esac
                if printf '%s' "$line" | grep -Eq '(@@?|tcp:|udp:)[A-Za-z0-9._-]+:[0-9]+'; then
                    rsyslog_targets="${rsyslog_targets}${f}: ${line}
"
                fi
                if printf '%s' "$line" | grep -Eq 'omfwd|omrelp'; then
                    rsyslog_targets="${rsyslog_targets}${f}: ${line}
"
                fi
            done < "$f"
        done
        if [ -n "$rsyslog_targets" ]; then
            found=1
            local evidence=()
            local n=0
            local line
            while IFS= read -r line; do
                [ -z "$line" ] && continue
                evidence+=( "$line" )
                n=$(( n + 1 ))
                [ "$n" -ge 6 ] && break
            done <<EOF
${rsyslog_targets}
EOF
            print_finding 'HIGH' 'rsyslog forwards logs to remote target' "${evidence[@]}"
        fi
    fi

    # ─── syslog-ng ────────────────────────────────────────────
    if [ -d /etc/syslog-ng ]; then
        local sng_targets=''
        local f
        local sng_files=()
        for f in /etc/syslog-ng/syslog-ng.conf /etc/syslog-ng/conf.d/*.conf /etc/syslog-ng/*.conf; do
            [ -r "$f" ] && sng_files+=( "$f" )
        done
        if [ ${#sng_files[@]} -gt 0 ]; then
            # grep across collected files (no shell exec, just one grep call).
            sng_targets=$(grep -hE 'destination[[:space:]]+[a-z0-9_]+[[:space:]]*\{|(network|tcp|udp|syslog)\(' \
                "${sng_files[@]}" 2>/dev/null | head -10)
        fi
        if [ -n "$sng_targets" ]; then
            found=1
            local evidence=()
            local line
            while IFS= read -r line; do
                [ -z "$line" ] && continue
                # Trim leading whitespace
                line="${line#"${line%%[![:space:]]*}"}"
                evidence+=( "$line" )
            done <<EOF
${sng_targets}
EOF
            print_finding 'HIGH' 'syslog-ng configured with remote destination' "${evidence[@]}"
        fi
    fi

    # ─── systemd-journald ─────────────────────────────────────
    local journald_files=()
    [ -r /etc/systemd/journald.conf ] && journald_files+=( /etc/systemd/journald.conf )
    if [ -d /etc/systemd/journald.conf.d ]; then
        local f
        for f in /etc/systemd/journald.conf.d/*.conf; do
            [ -r "$f" ] && journald_files+=( "$f" )
        done
    fi
    if [ ${#journald_files[@]} -gt 0 ]; then
        local fwd
        fwd=$(grep -hE '^[[:space:]]*ForwardTo(Syslog|KMsg|Console|Wall)[[:space:]]*=[[:space:]]*yes' \
              "${journald_files[@]}" 2>/dev/null)
        if [ -n "$fwd" ]; then
            found=1
            local evidence=()
            local line
            while IFS= read -r line; do
                [ -z "$line" ] && continue
                line="${line#"${line%%[![:space:]]*}"}"
                evidence+=( "$line" )
            done <<EOF
${fwd}
EOF
            print_finding 'MED' 'systemd-journald forwarding enabled' "${evidence[@]}"
        fi
    fi

    if [ "$found" -eq 0 ]; then
        print_info 'No remote syslog forwarding configured.'
    fi
}

# ═════════════════════════════════════════════════════════════════════════
# detect_auditd
# ═════════════════════════════════════════════════════════════════════════

detect_auditd() {
    print_section 'AUDITD'

    local svc_active='no'
    if service_is_active auditd 2>/dev/null; then
        svc_active='yes'
    elif service_is_active auditd.service 2>/dev/null; then
        svc_active='yes'
    fi

    local pids
    pids=$(pids_by_comm_regex '^auditd$')
    local auditd_running='no'
    [ -n "$pids" ] && auditd_running='yes'

    local conf_exists='no'
    [ -r /etc/audit/auditd.conf ] && conf_exists='yes'

    if [ "$svc_active" = 'no' ] && [ "$auditd_running" = 'no' ] && [ "$conf_exists" = 'no' ]; then
        print_info 'auditd not present.'
        return
    fi

    local evidence=()
    if [ "$auditd_running" = 'yes' ]; then
        local apid
        for apid in $pids; do
            evidence+=( "Process: auditd (PID ${apid})" )
            break
        done
    fi
    if [ "$svc_active" = 'yes' ]; then
        evidence+=( "Service: active" )
    fi
    if [ "$conf_exists" = 'yes' ]; then
        local log_format max_log
        log_format=$(grep -E '^[[:space:]]*log_format' /etc/audit/auditd.conf 2>/dev/null | head -1)
        max_log=$(grep -E '^[[:space:]]*max_log_file' /etc/audit/auditd.conf 2>/dev/null | head -1)
        [ -n "$log_format" ] && evidence+=( "Config:  ${log_format}" )
        [ -n "$max_log" ]    && evidence+=( "Config:  ${max_log}" )
    fi

    # audisp / plugins
    local plugins_dir=''
    if [ -d /etc/audit/plugins.d ]; then
        plugins_dir='/etc/audit/plugins.d'
    elif [ -d /etc/audisp/plugins.d ]; then
        plugins_dir='/etc/audisp/plugins.d'
    fi
    if [ -n "$plugins_dir" ]; then
        local pf active_plugins=''
        for pf in "$plugins_dir"/*.conf; do
            [ -r "$pf" ] || continue
            if grep -qE '^[[:space:]]*active[[:space:]]*=[[:space:]]*yes' "$pf"; then
                active_plugins="${active_plugins}${pf##*/} "
            fi
        done
        active_plugins="${active_plugins% }"
        if [ -n "$active_plugins" ]; then
            evidence+=( "Plugins: ${active_plugins}" )
            # Plugins like au-remote / syslog forward events out of host.
            case "$active_plugins" in
            esac
        fi
    fi

    # Rules — count declared static rules. We deliberately do NOT shell out
    # to `auditctl -l` (runtime ruleset query) so the script has no
    # dependency on the audit-userspace package.
    local rule_count=0
    if [ -d /etc/audit/rules.d ]; then
        local rf
        for rf in /etc/audit/rules.d/*.rules; do
            [ -r "$rf" ] || continue
            local rc
            rc=$(grep -cvE '^[[:space:]]*(#|$)' "$rf" 2>/dev/null)
            rule_count=$(( rule_count + rc ))
        done
        if [ "$rule_count" -gt 0 ]; then
            evidence+=( "Rules:   ${rule_count} declared in /etc/audit/rules.d/*.rules" )
        fi
    fi

    if [ "$auditd_running" = 'yes' ] || [ "$svc_active" = 'yes' ]; then
        print_finding 'HIGH' 'auditd is active' "${evidence[@]}"
    else
        print_finding 'MED' 'auditd installed but not active' "${evidence[@]}"
    fi
}

# ═════════════════════════════════════════════════════════════════════════
# detect_ebpf_monitoring
# ═════════════════════════════════════════════════════════════════════════

# Map an eBPF program / pinned object name to a product, if recognisable.
ebpf_attribute_name() {
    local n="$1"
    case "$n" in
        falco_*|*falco*) printf 'Falco' ;;
        tetragon_*|*tetragon*) printf 'Tetragon (Cilium)' ;;
        tracee_*|*tracee*) printf 'Tracee (Aqua)' ;;
        cilium_*|*cilium*) printf 'Cilium' ;;
        sysdig_*|*sysdig*|drsysdig*) printf 'Sysdig Secure' ;;
        pixie_*|*pixie*|px_*) printf 'Pixie (New Relic)' ;;
        kindling*) printf 'Kindling' ;;
        cs_*|cs-*) printf 'CrowdStrike eBPF probe' ;;
        bpftrace_*) printf 'bpftrace script' ;;
        bcc_*) printf 'BCC tool' ;;
        *) printf '' ;;
    esac
}

detect_ebpf_monitoring() {
    print_section 'EBPF MONITORING'

    local any_finding=0

    # ─── Level 2: host processes / files / systemd / lsmod ────
    # Run even in containers — covers cases where we share PID ns with host.
    local known_ebpf_regex='^(falco|tetragon|tracee|sysdig|dragent|cilium-agent|pixie|kindling|inspektor)'
    local pids
    pids=$(pids_by_comm_regex "$known_ebpf_regex")

    if [ -n "$pids" ]; then
        local pid
        for pid in $pids; do
            local comm exe attributed
            comm=$(comm_of "$pid")
            exe=$(exe_of "$pid")
            [ -z "$exe" ] && exe='(no exe link)'
            attributed=$(ebpf_attribute_name "$comm")
            [ -z "$attributed" ] && attributed="${comm}"
            print_finding 'HIGH' "eBPF security tool: ${attributed} — process running" \
                "PID:     ${pid}" \
                "Exe:     ${exe}" \
                "Comm:    ${comm}"
            any_finding=1
        done
    fi

    # Filesystem install paths
    local p
    local ebpf_paths='/etc/falco /etc/tetragon /opt/tracee /opt/draios /etc/cilium /etc/sysdig-secure /opt/pixie'
    for p in $ebpf_paths; do
        [ -d "$p" ] || continue
        local product
        case "$p" in
            */falco)     product='Falco' ;;
            */tetragon)  product='Tetragon (Cilium)' ;;
            */tracee)    product='Tracee (Aqua)' ;;
            */draios)    product='Sysdig Secure' ;;
            */cilium)    product='Cilium' ;;
            */sysdig-secure) product='Sysdig Secure' ;;
            */pixie)     product='Pixie' ;;
            *)           product="${p##*/}" ;;
        esac
        print_finding 'MED' "eBPF tool install path present: ${product}" \
            "Path:    ${p}"
        any_finding=1
    done

    # systemd unit files — native scan of well-known unit directories.
    # No `systemctl list-units` dependency.
    if is_standard_or_higher && ! is_in_container; then
        local sd uf bn
        for sd in /etc/systemd/system /run/systemd/system /lib/systemd/system /usr/lib/systemd/system; do
            [ -d "$sd" ] || continue
            for uf in "$sd"/*.service; do
                [ -f "$uf" ] || continue
                bn="${uf##*/}"
                case "$bn" in
                    *falco*|*tetragon*|*tracee*|*sysdig*|*cilium*|*pixie*|*kindling*)
                        ;;
                    *) continue ;;
                esac
                local short="${bn%.service}"
                local active='inactive'
                service_is_active "$bn" && active='active (cgroup has PIDs)'
                print_finding 'MED' "systemd unit file: ${short}" \
                    "Unit:    ${uf}" \
                    "State:   ${active}"
                any_finding=1
            done
        done
    fi

    # Loaded kernel modules (some eBPF tools have aux modules; bpf itself is
    # usually builtin so absence means nothing).
    if [ -r /proc/modules ]; then
        local mods
        mods=$(grep -iE '^(falco|tracee|sysdig|dragent)' /proc/modules 2>/dev/null || true)
        if [ -n "$mods" ]; then
            local mline
            while IFS= read -r mline; do
                [ -z "$mline" ] && continue
                local modname="${mline%% *}"
                print_finding 'HIGH' "Kernel module loaded: ${modname}" \
                    "Source:  /proc/modules" \
                    "Line:    ${mline}"
                any_finding=1
            done <<EOF
${mods}
EOF
        fi
    fi

    # ─── Native kernel-side eBPF inspection (no bpftool dependency) ──
    # Sources we read directly:
    #   /sys/fs/bpf/                    — pinned eBPF objects (programs/maps/links)
    #   /sys/kernel/tracing/kprobe_events     (newer kernels — tracefs)
    #   /sys/kernel/tracing/uprobe_events
    #   /sys/kernel/debug/tracing/kprobe_events (older — debugfs)
    #   /sys/kernel/debug/tracing/uprobe_events
    # Some of these need root or CAP_SYS_ADMIN to read. We try anyway and
    # silently fall through if denied.

    # Pinned objects under /sys/fs/bpf
    if [ -d /sys/fs/bpf ]; then
        local pinned
        pinned=$(find /sys/fs/bpf/ -mindepth 1 -maxdepth 4 \( -type f -o -type l \) 2>/dev/null | head -30)
        if [ -n "$pinned" ]; then
            local pinned_line bname attr
            while IFS= read -r pinned_line; do
                [ -z "$pinned_line" ] && continue
                bname="${pinned_line##*/}"
                attr=$(ebpf_attribute_name "$bname")
                local title='eBPF pinned object'
                [ -n "$attr" ] && title="eBPF pinned object (attributed to ${attr})"
                print_finding 'MED' "$title" \
                    "Path:    ${pinned_line}" \
                    "Source:  /sys/fs/bpf walk"
                any_finding=1
            done <<EOF
${pinned}
EOF
        fi
    fi

    # kprobes — try tracefs first, then debugfs.
    local kprobe_src=''
    if [ -r /sys/kernel/tracing/kprobe_events ]; then
        kprobe_src='/sys/kernel/tracing/kprobe_events'
    elif [ -r /sys/kernel/debug/tracing/kprobe_events ]; then
        kprobe_src='/sys/kernel/debug/tracing/kprobe_events'
    fi
    if [ -n "$kprobe_src" ]; then
        # `grep -c` already prints '0' on empty match but returns exit 1
        # in that case — so we ignore exit status and only look at stdout.
        # The previous `|| printf '0'` form appended a SECOND '0' onto a
        # value that was already '0\n', producing 'kp_count="0\n0"' which
        # broke the arithmetic test below.
        local kp_count
        kp_count=$(grep -c . "$kprobe_src" 2>/dev/null)
        [ -z "$kp_count" ] && kp_count=0
        if [ "$kp_count" -gt 0 ]; then
            local kp_sample
            kp_sample=$(head -3 "$kprobe_src" 2>/dev/null | tr '\n' '|' | sed 's/|$//')
            print_finding 'MED' "${kp_count} active kprobe(s)" \
                "Source:  ${kprobe_src}" \
                "Sample:  ${kp_sample}"
            any_finding=1
        fi
    fi

    # uprobes — same dual location.
    local uprobe_src=''
    if [ -r /sys/kernel/tracing/uprobe_events ]; then
        uprobe_src='/sys/kernel/tracing/uprobe_events'
    elif [ -r /sys/kernel/debug/tracing/uprobe_events ]; then
        uprobe_src='/sys/kernel/debug/tracing/uprobe_events'
    fi
    if [ -n "$uprobe_src" ]; then
        local up_count
        up_count=$(grep -c . "$uprobe_src" 2>/dev/null)
        [ -z "$up_count" ] && up_count=0
        if [ "$up_count" -gt 0 ]; then
            local up_sample
            up_sample=$(head -3 "$uprobe_src" 2>/dev/null | tr '\n' '|' | sed 's/|$//')
            print_finding 'MED' "${up_count} active uprobe(s)" \
                "Source:  ${uprobe_src}" \
                "Sample:  ${up_sample}"
            any_finding=1
        fi
    fi

    # ─── Level 1: indirect indicators (unprivileged container) ─
    # Only emit these if direct evidence did not surface above.
    if [ "$any_finding" -eq 0 ] && is_in_container; then
        if [ "$CTX_SECCOMP_MODE" = 'filter' ] || [ "$CTX_SECCOMP_MODE" = 'strict' ]; then
            print_finding 'LOW' 'Indirect indicator: active seccomp filter' \
                "Source:  /proc/self/status (Seccomp=${CTX_SECCOMP_MODE})" \
                "Note:    host may be running eBPF security tools (Falco/Tetragon/Tracee)" \
                "         which are not directly visible from this container"
            any_finding=1
        fi
        local ptrace_scope
        if [ -r /proc/sys/kernel/yama/ptrace_scope ]; then
            read -r ptrace_scope < /proc/sys/kernel/yama/ptrace_scope 2>/dev/null
            if [ -n "${ptrace_scope:-}" ] && [ "$ptrace_scope" != '0' ]; then
                print_finding 'LOW' "Yama ptrace_scope=${ptrace_scope}" \
                    "Source:  /proc/sys/kernel/yama/ptrace_scope" \
                    "Note:    process introspection restricted"
                any_finding=1
            fi
        fi
    fi

    if [ "$any_finding" -eq 0 ]; then
        if is_in_container && [ "$CTX_CAP_BPF" != 'yes' ]; then
            print_info 'No direct eBPF evidence. We are in an unprivileged container — host-side'
            print_info 'eBPF monitoring (if any) is not visible from here.'
        elif ! is_root; then
            print_info 'No eBPF evidence at this privilege level. /sys/fs/bpf and tracefs'
            print_info 'often require root to enumerate — try `sudo` for fuller visibility.'
        else
            print_info 'No eBPF programs / pinned objects / probes detected.'
        fi
    fi
}

# ═════════════════════════════════════════════════════════════════════════
# detect_scheduled_jobs
# ═════════════════════════════════════════════════════════════════════════

detect_scheduled_jobs() {
    print_section 'SCHEDULED JOBS'

    local any=0
    # Outbound HTTP / reverse-shell indicators in cron actions. Earlier
    # versions also matched bare `base64 -d`, but that caused false
    # positives on legitimate vendor installers (Chrome's cron.daily job
    # uses `base64 -d > .../google-chrome.gpg` to decode an inline GPG
    # signing key — not exfil). We now only flag base64 when it is
    # decoded INTO a shell (pipe to sh/bash/python/exec/eval).
    local susp_regex='(curl|wget|nc[[:space:]]|/dev/tcp/|base64[[:space:]]+-d[[:space:]].*\|[[:space:]]*(sh|bash|python|exec|eval))'

    # System cron directories
    local d
    for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
        [ -d "$d" ] || continue
        local f
        for f in "$d"/*; do
            [ -f "$f" ] && [ -r "$f" ] || continue
            local hits
            hits=$(grep -E "$susp_regex" "$f" 2>/dev/null | head -3)
            if [ -n "$hits" ]; then
                any=1
                local evidence=()
                evidence+=( "File:    ${f}" )
                local line
                while IFS= read -r line; do
                    [ -z "$line" ] && continue
                    line="${line#"${line%%[![:space:]]*}"}"
                    evidence+=( "Action:  ${line}" )
                done <<EOF
${hits}
EOF
                print_finding 'MED' 'Scheduled job invokes outbound HTTP tool' "${evidence[@]}"
            fi
        done
    done

    # /etc/crontab itself
    if [ -r /etc/crontab ]; then
        local hits
        hits=$(grep -E "$susp_regex" /etc/crontab 2>/dev/null | head -3)
        if [ -n "$hits" ]; then
            any=1
            local evidence=()
            evidence+=( 'File:    /etc/crontab' )
            local line
            while IFS= read -r line; do
                [ -z "$line" ] && continue
                line="${line#"${line%%[![:space:]]*}"}"
                evidence+=( "Action:  ${line}" )
            done <<EOF
${hits}
EOF
            print_finding 'MED' 'Scheduled job in /etc/crontab uses curl/wget' "${evidence[@]}"
        fi
    fi

    # User crontabs (only root can read all of them)
    if is_root; then
        local dir
        for dir in /var/spool/cron/crontabs /var/spool/cron; do
            [ -d "$dir" ] || continue
            local cf
            for cf in "$dir"/*; do
                [ -f "$cf" ] && [ -r "$cf" ] || continue
                local user="${cf##*/}"
                local hits
                hits=$(grep -E "$susp_regex" "$cf" 2>/dev/null | head -2)
                if [ -n "$hits" ]; then
                    any=1
                    local evidence=()
                    evidence+=( "User:    ${user}" )
                    evidence+=( "File:    ${cf}" )
                    local line
                    while IFS= read -r line; do
                        [ -z "$line" ] && continue
                        line="${line#"${line%%[![:space:]]*}"}"
                        evidence+=( "Action:  ${line}" )
                    done <<EOF
${hits}
EOF
                    print_finding 'MED' "User cron uses curl/wget" "${evidence[@]}"
                fi
            done
        done
    elif ! is_stealth; then
        # Own crontab — try to read the spool file directly. On most distros
        # this is readable only by root (mode 1730 root:crontab), so the
        # check usually no-ops for unprivileged users. We do NOT shell out
        # to `crontab -l` (no cronie dependency) and we use a native
        # /etc/passwd lookup for the username (no `id -un` exec).
        # Skipped entirely in stealth — /etc/passwd reads can show up in
        # user-enumeration detection rules.
        local user own
        user=$(get_username_for_uid "$(get_self_uid)")
        if [ "$user" != '?' ]; then
            own=''
            local cf
            for cf in "/var/spool/cron/crontabs/${user}" "/var/spool/cron/${user}"; do
                if [ -r "$cf" ]; then
                    own=$(grep -E "$susp_regex" "$cf" 2>/dev/null | head -2)
                    if [ -n "$own" ]; then
                        any=1
                        local evidence=()
                        evidence+=( "File:    ${cf}" )
                        local line
                        while IFS= read -r line; do
                            [ -z "$line" ] && continue
                            evidence+=( "Action:  ${line}" )
                        done <<EOF
${own}
EOF
                        print_finding 'LOW' 'Current user crontab uses curl/wget' "${evidence[@]}"
                    fi
                    break
                fi
            done
        fi
    fi

    # systemd timers — native scan of unit directories. No `systemctl list-timers`.
    if is_standard_or_higher; then
        local sd tf bn unit_file
        for sd in /etc/systemd/system /run/systemd/system /lib/systemd/system /usr/lib/systemd/system; do
            [ -d "$sd" ] || continue
            for tf in "$sd"/*.timer; do
                [ -f "$tf" ] || continue
                bn="${tf##*/}"
                # Find paired service file. Same directory first, then siblings.
                unit_file=''
                local svc_name="${bn%.timer}.service"
                local sd2
                for sd2 in "$sd" /etc/systemd/system /run/systemd/system /lib/systemd/system /usr/lib/systemd/system; do
                    if [ -r "${sd2}/${svc_name}" ]; then
                        unit_file="${sd2}/${svc_name}"
                        break
                    fi
                done
                [ -n "$unit_file" ] || continue
                local exec_line
                exec_line=$(grep -E '^Exec(Start|StartPre|StartPost)' "$unit_file" 2>/dev/null \
                            | grep -E "$susp_regex" | head -1)
                if [ -n "$exec_line" ]; then
                    any=1
                    print_finding 'MED' "systemd timer with curl/wget action: ${bn}" \
                        "Timer:   ${tf}" \
                        "Service: ${unit_file}" \
                        "Exec:    ${exec_line}"
                fi
            done
        done
    fi

    if [ "$any" -eq 0 ]; then
        print_info 'No scheduled jobs with outbound HTTP actions detected.'
    fi
}

# ═════════════════════════════════════════════════════════════════════════
# detect_network_conns
# ═════════════════════════════════════════════════════════════════════════

# Convert a hex IPv4 address (8 hex chars from /proc/net/tcp) to dotted form.
# The kernel prints s_addr as %08X — on little-endian hosts that means the
# bytes appear in reverse order, so we read them tail-first.
decode_hex_ipv4() {
    local hex="$1"
    [ "${#hex}" -eq 8 ] || { printf '%s' "$hex"; return; }
    local b4=$((16#${hex:0:2}))
    local b3=$((16#${hex:2:2}))
    local b2=$((16#${hex:4:2}))
    local b1=$((16#${hex:6:2}))
    printf '%d.%d.%d.%d' "$b1" "$b2" "$b3" "$b4"
}

# Convert a hex IPv6 address (32 hex chars from /proc/net/tcp6) to colon form.
# Kernel prints four __be32 words as %08X each; on little-endian hosts every
# 32-bit chunk has its bytes reversed, so we byte-swap chunk-by-chunk before
# regrouping into eight 16-bit fields. No RFC 5952 compression — readability
# in plain text trumps cleverness here.
decode_hex_ipv6() {
    local hex="$1"
    [ "${#hex}" -eq 32 ] || { printf '%s' "$hex"; return; }
    local i out=''
    for i in 0 8 16 24; do
        local c="${hex:$i:8}"
        local s="${c:6:2}${c:4:2}${c:2:2}${c:0:2}"
        if [ -z "$out" ]; then
            out="${s:0:4}:${s:4:4}"
        else
            out="${out}:${s:0:4}:${s:4:4}"
        fi
    done
    printf '%s' "$out"
}

# Look up the friendly label for a peer port.
siem_port_label() {
    case "$1" in
        514|601|6514) printf 'syslog' ;;
        1514|1515)    printf 'Wazuh manager' ;;
        5044)         printf 'Logstash beats input' ;;
        8089|9997)    printf 'Splunk' ;;
        9200|9243)    printf 'Elasticsearch' ;;
        24224)        printf 'Fluentd' ;;
        2003)         printf 'Graphite' ;;
        4317|4318)    printf 'OpenTelemetry collector' ;;
        5985|5986)    printf 'WinRM' ;;
        *)            printf 'SIEM/observability port' ;;
    esac
}

# Set of SIEM ports we flag. Mirror of $SIEM_PORTS as a case glob list.
is_siem_port() {
    case "$1" in
        514|601|1514|1515|5044|5985|5986|6514|8089|9200|9243|9997|24224|2003|4317|4318) return 0 ;;
    esac
    return 1
}

# Populate a global "INODE_TO_PID" array by scanning /proc/*/fd/* for
# socket:[INODE] symlinks. Restricted to a given set of interesting inodes
# (newline-separated) to keep the scan cheap.
# Outputs: writes pairs as lines "INODE PID EXE COMM" to stdout.
attribute_inodes() {
    local interested="$1"
    [ -z "$interested" ] && return 0

    local pid_dir fd link inode
    for pid_dir in /proc/[0-9]*; do
        [ -d "$pid_dir/fd" ] || continue
        # Some PIDs disappear mid-scan; readlink failures are ignored.
        for fd in "$pid_dir"/fd/*; do
            [ -L "$fd" ] || continue
            link=$(readlink "$fd" 2>/dev/null) || continue
            case "$link" in
                'socket:['*']') ;;
                *) continue ;;
            esac
            inode="${link#socket:\[}"
            inode="${inode%\]}"
            case "
${interested}
" in
                *"
${inode}
"*)
                    local p="${pid_dir##*/}"
                    local e c
                    e=$(exe_of "$p"); [ -z "$e" ] && e='(no exe link)'
                    c=$(comm_of "$p")
                    printf '%s %s %s %s\n' "$inode" "$p" "$e" "$c"
                    ;;
            esac
        done
    done
}

detect_network_conns() {
    print_section 'NETWORK CONNECTIONS'

    if is_stealth; then
        print_info 'Skipped in stealth mode.'
        return
    fi

    # Pass 1 — read /proc/net/tcp and /proc/net/tcp6, collect ESTAB
    # connections whose PEER port is on our SIEM-port watchlist.
    # Columns of /proc/net/tcp{,6}:
    #   sl  local_address  rem_address  st  tx_queue:rx_queue  tr:tm->when  retrnsmt  uid  timeout  inode  ...
    # state code 01 = TCP_ESTABLISHED.
    local found=''            # multi-line: "inode|peer_str|port|label|src"
    local interested_inodes=''
    local f src_label
    for f in /proc/net/tcp /proc/net/tcp6; do
        [ -r "$f" ] || continue
        case "$f" in
            *tcp6) src_label='/proc/net/tcp6' ;;
            *)     src_label='/proc/net/tcp' ;;
        esac
        local line
        while IFS= read -r line; do
            # Skip header line which always contains "local_address".
            case "$line" in *local_address*) continue ;; esac
            # Defensive: skip blank lines.
            [ -z "$line" ] && continue
            # Tokenize into positional params for cheap field access.
            # shellcheck disable=SC2086
            set -- $line
            [ "$#" -ge 10 ] || continue
            local state="$4"
            [ "$state" = '01' ] || continue
            local rem="$3"
            local inode="${10}"
            local hex_addr="${rem%:*}"
            local hex_port="${rem##*:}"
            local port=$((16#${hex_port}))
            is_siem_port "$port" || continue
            local peer_addr
            if [ "${#hex_addr}" -eq 8 ]; then
                peer_addr=$(decode_hex_ipv4 "$hex_addr")
            elif [ "${#hex_addr}" -eq 32 ]; then
                peer_addr="[$(decode_hex_ipv6 "$hex_addr")]"
            else
                peer_addr="$hex_addr"
            fi
            local label
            label=$(siem_port_label "$port")
            found="${found}
${inode}|${peer_addr}:${port}|${port}|${label}|${src_label}"
            interested_inodes="${interested_inodes}
${inode}"
        done < "$f"
    done

    # Strip leading newline.
    found="${found#$'\n'}"
    interested_inodes="${interested_inodes#$'\n'}"

    if [ -z "$found" ]; then
        print_info 'No outbound connections on SIEM-typical ports.'
        return
    fi

    # Pass 2 — best-effort process attribution. Walking /proc/*/fd as a
    # non-root user only sees our own sockets; under root we see everyone.
    local attr_lines
    attr_lines=$(attribute_inodes "$interested_inodes")

    # Pass 3 — emit one finding per matched connection.
    local entry
    while IFS= read -r entry; do
        [ -z "$entry" ] && continue
        local e_inode e_peer e_port e_label e_src
        IFS='|' read -r e_inode e_peer e_port e_label e_src <<EOF
${entry}
EOF
        local proc_info='(not attributed — re-run as root to walk all /proc/*/fd)'
        if [ -n "$attr_lines" ]; then
            local aline
            while IFS= read -r aline; do
                [ -z "$aline" ] && continue
                local a_inode rest
                a_inode="${aline%% *}"
                rest="${aline#* }"
                if [ "$a_inode" = "$e_inode" ]; then
                    # rest = "PID EXE COMM"
                    local a_pid a_exe a_comm
                    a_pid="${rest%% *}"; rest="${rest#* }"
                    a_exe="${rest% *}"
                    a_comm="${rest##* }"
                    proc_info="${a_exe} (PID ${a_pid}, comm=${a_comm})"
                    break
                fi
            done <<EOF
${attr_lines}
EOF
        fi
        print_finding 'MED' "Outbound connection (${e_label})" \
            "Peer:    ${e_peer}" \
            "Process: ${proc_info}" \
            "Inode:   ${e_inode}" \
            "Source:  ${e_src}"
    done <<EOF
${found}
EOF
}

# ═════════════════════════════════════════════════════════════════════════
# detect_cloud_agents
# ═════════════════════════════════════════════════════════════════════════

detect_cloud_agents() {
    print_section 'CLOUD TELEMETRY AGENTS'

    local pids paths svc
    local any=0

    # AWS CloudWatch Agent
    pids=$(pids_by_comm_regex '^amazon-cloudwa|^cloudwatch-agen')
    paths=$(existing_paths /opt/aws/amazon-cloudwatch-agent /etc/amazon/amazon-cloudwatch-agent)
    svc='no'
    service_is_active amazon-cloudwatch-agent && svc='yes'
    report_cloud 'AWS CloudWatch Agent' "$pids" "$paths" "$svc" && any=1

    # Azure Monitor Agent (AMA) and legacy OMS Agent
    pids=$(pids_by_comm_regex '^(omsagent|azuremonitoragent|mdsd|amacoreagent)$')
    paths=$(existing_paths /etc/opt/microsoft/omsagent /etc/opt/microsoft/azuremonitoragent /opt/microsoft/azuremonitoragent)
    svc='no'
    service_is_active omsagent && svc='yes'
    service_is_active azuremonitoragent && svc='yes'
    report_cloud 'Azure Monitor Agent (AMA/OMS)' "$pids" "$paths" "$svc" && any=1

    # Google Cloud Ops Agent
    pids=$(pids_by_comm_regex '^(google_cloud_o|google-cloud-o|otelopscol|fluent-bit)$')
    paths=$(existing_paths /etc/google-cloud-ops-agent /opt/google-cloud-ops-agent)
    svc='no'
    service_is_active google-cloud-ops-agent && svc='yes'
    if [ -n "$paths" ] || [ "$svc" = 'yes' ]; then
        report_cloud 'Google Cloud Ops Agent' "$pids" "$paths" "$svc" && any=1
    fi

    # Datadog Agent — filter PIDs to those whose exe lives under datadog-agent
    pids=$(pids_by_comm_regex '^(datadog-agent|trace-agent|process-agent|system-probe|agent)$')
    paths=$(existing_paths /etc/datadog-agent /opt/datadog-agent)
    svc='no'
    service_is_active datadog-agent && svc='yes'
    if [ -n "$paths" ] || [ "$svc" = 'yes' ]; then
        local filtered=''
        local dp
        for dp in $pids; do
            local exe
            exe=$(exe_of "$dp" 2>/dev/null || true)
            case "${exe:-}" in
                */datadog-agent*) filtered="${filtered}${dp}
" ;;
            esac
        done
        report_cloud 'Datadog Agent' "$filtered" "$paths" "$svc" && any=1
    fi

    # New Relic Infrastructure
    pids=$(pids_by_comm_regex '^(newrelic-infra|nri-)')
    paths=$(existing_paths /etc/newrelic-infra /var/db/newrelic-infra)
    svc='no'
    service_is_active newrelic-infra && svc='yes'
    report_cloud 'New Relic Infrastructure' "$pids" "$paths" "$svc" && any=1

    # Splunk OpenTelemetry Collector / Otel collector
    pids=$(pids_by_comm_regex '^(otelcol|otelcol-contrib|splunk-otel-co)')
    paths=$(existing_paths /etc/otel /etc/otel-collector /etc/splunk-otel-collector)
    svc='no'
    service_is_active splunk-otel-collector && svc='yes'
    service_is_active otelcol && svc='yes'
    report_cloud 'OpenTelemetry Collector' "$pids" "$paths" "$svc" && any=1

    [ "$any" -eq 0 ] && print_info 'No cloud telemetry agents detected.'
}

# Same shape as report_agent. Returns 0 if any finding emitted, 1 otherwise.
# Emits one finding per signal (no aggregation).
report_cloud() {
    local name="$1"
    local pids="$2"
    local path_hits="$3"
    local svc_active="$4"

    local emitted=0

    if [ -n "$pids" ]; then
        local pid
        for pid in $pids; do
            local exe comm
            exe=$(exe_of "$pid")
            [ -z "$exe" ] && exe='(no exe link)'
            comm=$(comm_of "$pid")
            print_finding 'HIGH' "${name}: process running" \
                "PID:     ${pid}" \
                "Exe:     ${exe}" \
                "Comm:    ${comm}"
            emitted=1
        done
    fi

    if [ -n "$path_hits" ]; then
        local p
        for p in $path_hits; do
            print_finding 'MED' "${name}: install path present" \
                "Path:    ${p}"
            emitted=1
        done
    fi

    if [ "$svc_active" = 'yes' ]; then
        print_finding 'HIGH' "${name}: systemd unit active" \
            "Source:  cgroup.procs has PIDs (system.slice)"
        emitted=1
    fi

    [ "$emitted" -eq 1 ] && return 0
    return 1
}

# ═════════════════════════════════════════════════════════════════════════
# Argument parsing
# ═════════════════════════════════════════════════════════════════════════

print_help() {
    cat <<EOF
htaudit.sh v${HTAUDIT_VERSION} — Linux host telemetry auditor

Usage: htaudit.sh [--stealth | --standard | --full]

Modes (mutually exclusive; default: --standard):
  --stealth    Pure /proc & known-config reads, no /proc/*/fd walk, no
               identity disclosure (no /etc/hostname / /etc/passwd lookups,
               no "Running as" / "Hostname" header lines).
  --standard   Default. Adds /proc/net/{tcp,tcp6} parsing, inode→PID
               correlation via /proc/*/fd, cgroup.procs unit-active checks.
  --full       Requires root. Same probes as --standard, but /proc/*/fd,
               /sys/fs/bpf and tracefs become readable to non-self PIDs.

  -h, --help     Show this help and exit.
  -V, --version  Print version and exit.

All modes are fully native — no external binaries required beyond POSIX
coreutils. State is read from /proc, /sys, and /etc directly.

Detectors (always all of them):
  classic_agents       Wazuh, Splunk UF, Beats, Fluentd, CrowdStrike, mdatp,
                       SentinelOne, Sysdig Agent, Kaspersky, osquery, NXLog,
                       Trend Micro, ESET
  syslog_forwarding    rsyslog/syslog-ng remote targets, journald forwarding
  auditd               Service state, plugins.d, rule count
  ebpf_monitoring      Falco, Tetragon, Tracee, Sysdig Secure, Cilium, Pixie
  scheduled_jobs       cron + systemd timers invoking curl/wget/nc/base64
  network_conns        Established conns to SIEM ports (5044/8089/9997/...)
  cloud_agents         AWS CloudWatch, Azure AMA/OMS, GCP Ops Agent, Datadog,
                       New Relic, OpenTelemetry collector

Output: plain text to stdout. To save:
  ./htaudit.sh > report.txt        or       ./htaudit.sh | tee report.txt

Examples:
  ./htaudit.sh
  ./htaudit.sh --stealth
  sudo ./htaudit.sh --full
  curl -fsSL <url>/htaudit.sh | bash -s -- --stealth

EOF
}

parse_args() {
    # Mutual exclusion: only one of --stealth / --standard / --full.
    local mode_count=0
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --stealth)
                MODE="$MODE_STEALTH"; mode_count=$(( mode_count + 1 )); shift ;;
            --standard)
                MODE="$MODE_STANDARD"; mode_count=$(( mode_count + 1 )); shift ;;
            --full)
                MODE="$MODE_FULL"; mode_count=$(( mode_count + 1 )); shift ;;
            -h|--help)
                print_help; exit 0 ;;
            -V|--version)
                printf 'htaudit.sh %s (%s)\n' "$HTAUDIT_VERSION" "$HTAUDIT_PLATFORM"; exit 0 ;;
            --) shift; break ;;
            -*)
                printf 'error: unknown option: %s\n' "$1" >&2
                printf 'try: htaudit.sh --help\n' >&2
                exit 2 ;;
            *)
                printf 'error: unexpected positional argument: %s\n' "$1" >&2
                exit 2 ;;
        esac
    done

    if [ "$mode_count" -gt 1 ]; then
        printf 'error: --stealth, --standard and --full are mutually exclusive\n' >&2
        exit 2
    fi

    # --full without root → warn and fall back to --standard.
    if [ "$MODE" = "$MODE_FULL" ] && ! is_root; then
        printf '[!] --full requires root; falling back to --standard\n' >&2
        MODE="$MODE_STANDARD"
    fi
}

# ═════════════════════════════════════════════════════════════════════════
# Main
# ═════════════════════════════════════════════════════════════════════════

run_detector() {
    local name="$1"
    print_dbg "running detector: $name"
    "detect_${name}"
}

main() {
    parse_args "$@"

    print_banner

    print_info "Mode:         ${MODE}"
    # Timestamp: bash builtin, no `date` exec.
    local ts
    printf -v ts '%(%Y-%m-%d %H:%M:%S)T' -1
    print_info "Started:      ${ts}"

    # Identity / hostname disclosure — gated by stealth mode.
    # /etc/hostname and /etc/passwd reads ARE flagged by host-fingerprint
    # detection rules, so we skip them entirely in stealth. /proc/self/*
    # is implicit per-process state and not a fingerprint indicator.
    if ! is_stealth; then
        local uid user_label
        uid=$(get_self_uid)
        if [ "$uid" = '0' ]; then
            user_label='root (uid 0)'
        else
            user_label="$(get_username_for_uid "$uid") (uid ${uid})"
        fi
        print_info "Running as:   ${user_label}"
        print_info "Hostname:     $(get_hostname_native)"
    fi

    # Context detection runs first — every detector may consult its results.
    detect_environment
    detect_capabilities
    print_context

    local d
    for d in $ALL_DETECTORS; do
        run_detector "$d"
    done
}

main "$@"
