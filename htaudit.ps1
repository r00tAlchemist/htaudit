#Requires -Version 5.1
<#
.SYNOPSIS
    Windows host telemetry auditor.

.DESCRIPTION
    Read-only audit utility for Windows. Enumerates EDR sensors, log
    forwarders, Sysmon, audit policy / PowerShell logging config,
    scheduled tasks, outbound connections to typical SIEM ports, and
    cloud telemetry agents. Designed for red team recon (understand
    what observes your activity before escalation) and blue team
    inventory (audit monitoring coverage).

    Genre reference: linpeas / htaudit.sh. Single self-contained .ps1,
    no external modules required, no network egress, no system mutation.
    Plain text output, no ANSI colors. Linpeas-style streaming findings:
    no summary block — each signal is its own finding with inherent
    severity (process / driver / service active = HIGH; install path =
    MED; indirect indicator = LOW). No count-based aggregation.

    Stealth mode avoids telemetry-flagged commands and reads — no
    whoami / hostname / systeminfo / wmic / Get-CimInstance, no /etc-
    style identity file reads. Header identity lines are gated off.

.PARAMETER Mode
    stealth | standard | full. Default: standard.

.PARAMETER Skip
    Comma-separated list of detector names to skip.

.PARAMETER Only
    Comma-separated list of detector names to run exclusively.

.PARAMETER Quiet
    Suppress banner and header lines.

.EXAMPLE
    .\htaudit.ps1 -Mode stealth
    .\htaudit.ps1 -Only classic_agents,sysmon
    .\htaudit.ps1 | Out-File -Encoding utf8 report.txt
#>

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = 'Plain-text CLI tool. [Console]::WriteLine is the right transport — Write-Output would pollute the pipeline and break function return values.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
    Justification = 'Script-level switches are read by helper functions via implicit scope chain. PSSA static analysis cannot trace this.')]
param(
    [switch]$Stealth,
    [switch]$Standard,
    [switch]$Full,
    [switch]$Help,
    [switch]$Version
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Continue'
$ProgressPreference   = 'SilentlyContinue'

# Force UTF-8 output so the box-drawing characters (═, ├─, └─) and the
# em-dashes used in titles render correctly. The default on Windows
# PowerShell 5.1 is CP1252 / OEM, which would turn the multi-byte UTF-8
# sequences into mojibake when piped through SSH or redirected to a file.
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $OutputEncoding = [System.Text.Encoding]::UTF8
} catch {
    Write-Debug "OutputEncoding override failed: $($_.Exception.Message)"
}

# `powershell.exe -NoProfile -File <script>` does not auto-load
# System.ServiceProcess (the SCM types live there). Without this Add-Type
# every Test-ServiceRunning call would silently return $false because
# `New-Object ServiceController` throws "type not found" and the catch
# swallows it. Loading here, once, guarantees the SCM API works for the
# rest of the run regardless of host profile state.
try { Add-Type -AssemblyName System.ServiceProcess -ErrorAction Stop } catch {
    Write-Debug "System.ServiceProcess load failed: $($_.Exception.Message)"
}

# Suppress noisy PSScriptAnalyzer rules we deliberately opt out of:
#   PSAvoidUsingWriteHost — we use [Console]::WriteLine instead.
#   PSUseSingularNouns    — detector functions use plural nouns by design.
# These are noted in the README rather than via inline attributes so the
# file stays a single flat script.

# =========================================================================
# Constants
# =========================================================================

$script:HtauditVersion  = '0.1.0'
$script:HtauditPlatform = 'windows'

# Detector slugs (also the order in which they run).
$script:AllDetectors = @(
    'classic_agents',
    'log_forwarding',
    'audit_policy',
    'sysmon',
    'scheduled_tasks',
    'network_conns',
    'cloud_agents'
)

# SIEM / observability TCP ports we flag in network_conns.
$script:SiemPorts = @(
    514, 601, 1514, 1515, 5044, 5985, 5986, 6514,
    8089, 9200, 9243, 9997, 24224, 2003, 4317, 4318
)

$script:SectionWidth = 60

# =========================================================================
# Context state (populated by Resolve-EnvironmentContext / -Capabilities)
# =========================================================================

$script:Ctx = [pscustomobject]@{
    Env                = 'host'        # host | container (Windows containers rare)
    IsAdmin            = $false
    IsVm               = $false
    Hypervisor         = 'none'        # virtualbox | vmware | hyperv | qemu | none
    PartOfDomain       = $false
    DomainName         = ''
    LanguageMode       = 'FullLanguage'
    PSScriptBlockLog   = $false
    PSModuleLog        = $false
    PSTranscription    = $false
    AmsiProviders      = @()
    AppLocker          = $false
    WDAC               = $false
    DefenderRealtime   = 'unknown'
    PSVersion          = $PSVersionTable.PSVersion.ToString()
    OSBuild            = 0
    OSName             = ''
}

# =========================================================================
# Banner
# =========================================================================

function Write-Banner {
    [Console]::WriteLine(' _     _                 _ _ _')
    [Console]::WriteLine('| |__ | |_ __ _ _   _ __| (_) |_')
    [Console]::WriteLine('| ''_ \| __/ _` | | | / _` | | __|')
    [Console]::WriteLine('| | | | || (_| | |_| \__ | | |_')
    [Console]::WriteLine("|_| |_|\__\__,_|\__,_|___/_|\__|  v$($script:HtauditVersion) ($($script:HtauditPlatform))")
    [Console]::WriteLine('')
    [Console]::WriteLine('   Host Telemetry Auditor — defensive recon tool')
    [Console]::WriteLine('')
}

# =========================================================================
# Output helpers — all go through [Console]::WriteLine so PSScriptAnalyzer
# stays quiet about Write-Host and so output behaves the same in any host.
# =========================================================================

function Write-Info {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Message)
    [Console]::WriteLine("[i] $Message")
}

function Write-Warn {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Message)
    [Console]::WriteLine("[!] $Message")
}

function Write-Dbg {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Message)
    # Debug output is opt-in via the HTAUDIT_DEBUG env var to keep the CLI
    # surface minimal (no -Verbose flag in the param block).
    if ($env:HTAUDIT_DEBUG) {
        [Console]::Error.WriteLine("[v] $Message")
    }
}

# Render: "═══ NAME ═════════════…" padded to $script:SectionWidth.
function Write-Section {
    param([Parameter(Mandatory)][string]$Name)
    $consumed = 4 + $Name.Length + 1
    $fillLen  = [Math]::Max(0, $script:SectionWidth - $consumed)
    $fill     = '═' * $fillLen
    [Console]::WriteLine('')
    [Console]::WriteLine("═══ $Name $fill")
    [Console]::WriteLine('')
}

# Write-Finding -Severity HIGH -Title 'X' -Evidence @('line', 'line')
#
# Renders:
#   [HIGH]   X
#            ├─ line
#            └─ line
#
# Pads the severity tag to 9 chars so titles align with the tree column.
# No counter side effects — linpeas-style, no summary needed.
function Write-Finding {
    param(
        [Parameter(Mandatory)][ValidateSet('HIGH','MED','LOW')][string]$Severity,
        [Parameter(Mandatory)][string]$Title,
        [string[]]$Evidence = @()
    )
    $pad = switch ($Severity) {
        'HIGH'  { '   ' }   # 3 spaces  -> "[HIGH]   " = 9 chars
        default { '    ' }  # 4 spaces  -> "[MED]    " / "[LOW]    " = 9 chars
    }
    [Console]::WriteLine("[$Severity]$pad$Title")
    $n = $Evidence.Count
    for ($i = 0; $i -lt $n; $i++) {
        $connector = if ($i -eq $n - 1) { '└─' } else { '├─' }
        [Console]::WriteLine("         $connector $($Evidence[$i])")
    }
}

# =========================================================================
# Predicates
# =========================================================================

function Test-Stealth  { $script:Mode -eq 'stealth' }
function Test-Standard { $script:Mode -eq 'standard' -or $script:Mode -eq 'full' }
function Test-Full     { $script:Mode -eq 'full' }

# Admin check via .NET principal — no exec, no syscall trail.
function Test-Admin {
    $id  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr  = New-Object Security.Principal.WindowsPrincipal($id)
    return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# =========================================================================
# Native primitives — low-noise wrappers around .NET / registry / fs.
# All callers go through these so we have one place to swap an
# implementation for a quieter one later.
# =========================================================================

# Pull running processes via .NET (no `Get-Process` cmdlet trail in PS
# transcript / module logging).
function Get-AllProcess {
    try {
        return [System.Diagnostics.Process]::GetProcesses()
    } catch {
        Write-Dbg "GetProcesses failed: $($_.Exception.Message)"
        return @()
    }
}

# Find processes whose Name (image base, no .exe) matches a regex.
function Find-ProcessByName {
    param([Parameter(Mandatory)][string]$Pattern)
    $hits = @()
    foreach ($p in (Get-AllProcess)) {
        try {
            if ($p.ProcessName -match $Pattern) { $hits += $p }
        } catch { Write-Dbg "swallowed: $($_.Exception.Message)" }
    }
    return $hits
}

# Best-effort exe path for a process. Requires same-user or admin to
# read MainModule for processes outside our token's reach.
function Get-ProcessExePath {
    param([Parameter(Mandatory)][System.Diagnostics.Process]$Process)
    try {
        return $Process.MainModule.FileName
    } catch {
        return '(no module access)'
    }
}

# Returns information about a Windows service, or $null if not installed.
# Output: @{ Name; Status; ImagePath }
# Uses ServiceController .NET class (no `Get-Service` cmdlet trail) +
# direct registry read for ImagePath, which ServiceController doesn't
# expose. This is the canonical "is this installed and what does it run"
# probe used by every classic-agent / cloud-agent / forwarder check.
function Get-ServiceInfo {
    param([Parameter(Mandatory)][string]$ServiceName)
    $status = $null
    try {
        $svc = New-Object System.ServiceProcess.ServiceController($ServiceName)
        $status = $svc.Status.ToString()
    } catch {
        return $null
    }
    $img = Read-RegistryValue -Hive HKLM `
        -SubKey "SYSTEM\CurrentControlSet\Services\$ServiceName" `
        -ValueName 'ImagePath'
    return @{
        Name      = $ServiceName
        Status    = $status
        ImagePath = if ($null -eq $img) { '' } else { "$img" }
    }
}

# Convenience wrapper — true iff the service is installed AND in Running
# state. Kept because a few callers only care about live state (e.g.
# Defender-realtime probe).
function Test-ServiceRunning {
    param([Parameter(Mandatory)][string]$ServiceName)
    $info = Get-ServiceInfo -ServiceName $ServiceName
    return ($null -ne $info -and $info.Status -eq 'Running')
}

# Filter a list of full paths down to those that exist.
function Get-ExistingPath {
    param([Parameter(Mandatory)][string[]]$Candidates)
    $out = @()
    foreach ($p in $Candidates) {
        if (Test-Path -LiteralPath $p -ErrorAction SilentlyContinue) { $out += $p }
    }
    return $out
}

# Read a single registry value. Returns $null on miss. Uses the
# Microsoft.Win32 .NET API rather than Get-ItemProperty so we avoid
# the cmdlet's transcript signature.
function Read-RegistryValue {
    param(
        [Parameter(Mandatory)][ValidateSet('HKLM','HKCU')][string]$Hive,
        [Parameter(Mandatory)][string]$SubKey,
        [Parameter(Mandatory)][string]$ValueName
    )
    try {
        $base = if ($Hive -eq 'HKLM') {
            [Microsoft.Win32.Registry]::LocalMachine
        } else {
            [Microsoft.Win32.Registry]::CurrentUser
        }
        $key = $base.OpenSubKey($SubKey)
        if ($null -eq $key) { return $null }
        try {
            return $key.GetValue($ValueName)
        } finally {
            $key.Close()
        }
    } catch {
        return $null
    }
}

# Does a registry subkey exist?
function Test-RegistryKey {
    param(
        [Parameter(Mandatory)][ValidateSet('HKLM','HKCU')][string]$Hive,
        [Parameter(Mandatory)][string]$SubKey
    )
    try {
        $base = if ($Hive -eq 'HKLM') {
            [Microsoft.Win32.Registry]::LocalMachine
        } else {
            [Microsoft.Win32.Registry]::CurrentUser
        }
        $key = $base.OpenSubKey($SubKey)
        if ($null -ne $key) { $key.Close(); return $true }
        return $false
    } catch {
        return $false
    }
}

# =========================================================================
# Context detection
# =========================================================================

function Resolve-EnvironmentContext {
    Write-Dbg 'resolving environment / hypervisor'

    $script:Ctx.IsAdmin = Test-Admin

    # Hypervisor signals from process list (no WMI):
    #   VBoxService.exe — VirtualBox guest additions
    #   vmtoolsd.exe    — VMware Tools
    #   vmmem / vmmemWSL— Hyper-V VM worker
    #   qemu-ga.exe     — QEMU guest agent
    #   prl_tools_service.exe — Parallels
    $hvProcs = @{
        'VBoxService'             = 'virtualbox'
        'VBoxTray'                = 'virtualbox'
        'vmtoolsd'                = 'vmware'
        'vm3dservice'             = 'vmware'
        'qemu-ga'                 = 'qemu'
        'prl_tools_service'       = 'parallels'
    }
    foreach ($p in (Get-AllProcess)) {
        try {
            $n = $p.ProcessName
            if ($hvProcs.ContainsKey($n)) {
                $script:Ctx.IsVm       = $true
                $script:Ctx.Hypervisor = $hvProcs[$n]
                break
            }
        } catch { Write-Dbg "swallowed: $($_.Exception.Message)" }
    }
    # Fallback hypervisor signal — registry SystemBiosVersion has
    # "VBOX" / "VMWARE" / "HYPER-V" / "QEMU" embedded.
    if (-not $script:Ctx.IsVm) {
        $bios = Read-RegistryValue -Hive HKLM -SubKey 'HARDWARE\DESCRIPTION\System\BIOS' -ValueName 'SystemManufacturer'
        if ($null -ne $bios) {
            $b = "$bios".ToLower()
            if     ($b -match 'innotek|virtualbox') { $script:Ctx.IsVm = $true; $script:Ctx.Hypervisor = 'virtualbox' }
            elseif ($b -match 'vmware')             { $script:Ctx.IsVm = $true; $script:Ctx.Hypervisor = 'vmware' }
            elseif ($b -match 'microsoft.*hyper')   { $script:Ctx.IsVm = $true; $script:Ctx.Hypervisor = 'hyperv' }
            elseif ($b -match 'qemu|kvm')           { $script:Ctx.IsVm = $true; $script:Ctx.Hypervisor = 'qemu' }
        }
    }

    # Domain membership — only check in non-stealth (env var read is
    # cheap, but the field is identity-revealing if printed).
    if (-not (Test-Stealth)) {
        $dnsDomain = $env:USERDNSDOMAIN
        if (-not [string]::IsNullOrEmpty($dnsDomain)) {
            $script:Ctx.PartOfDomain = $true
            $script:Ctx.DomainName   = $dnsDomain
        } else {
            $domain = Read-RegistryValue -Hive HKLM `
                -SubKey 'SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' `
                -ValueName 'Domain'
            if (-not [string]::IsNullOrEmpty($domain)) {
                $script:Ctx.PartOfDomain = $true
                $script:Ctx.DomainName   = "$domain"
            }
        }
    }

    # OS build — needed to evaluate which mitigations are even available.
    try {
        $script:Ctx.OSBuild = [System.Environment]::OSVersion.Version.Build
    } catch { Write-Dbg "swallowed: $($_.Exception.Message)" }
    $prodName = Read-RegistryValue -Hive HKLM `
        -SubKey 'SOFTWARE\Microsoft\Windows NT\CurrentVersion' `
        -ValueName 'ProductName'
    if ($null -ne $prodName) { $script:Ctx.OSName = "$prodName" }
}

function Resolve-CapabilityContext {
    Write-Dbg 'resolving PowerShell logging and policy capabilities'

    $script:Ctx.LanguageMode = $ExecutionContext.SessionState.LanguageMode.ToString()

    # PowerShell logging policies — registry only, no cmdlets.
    $sbl = Read-RegistryValue -Hive HKLM `
        -SubKey 'SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' `
        -ValueName 'EnableScriptBlockLogging'
    $script:Ctx.PSScriptBlockLog = ($sbl -eq 1)

    $ml = Read-RegistryValue -Hive HKLM `
        -SubKey 'SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' `
        -ValueName 'EnableModuleLogging'
    $script:Ctx.PSModuleLog = ($ml -eq 1)

    $tr = Read-RegistryValue -Hive HKLM `
        -SubKey 'SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' `
        -ValueName 'EnableTranscripting'
    $script:Ctx.PSTranscription = ($tr -eq 1)

    # AMSI providers (CLSIDs registered to the AMSI ABI).
    $amsiKey = 'SOFTWARE\Microsoft\AMSI\Providers'
    if (Test-RegistryKey -Hive HKLM -SubKey $amsiKey) {
        try {
            $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($amsiKey)
            if ($null -ne $key) {
                $script:Ctx.AmsiProviders = @($key.GetSubKeyNames())
                $key.Close()
            }
        } catch { Write-Dbg "swallowed: $($_.Exception.Message)" }
    }

    # AppLocker / WDAC quick presence check.
    if (Test-RegistryKey -Hive HKLM -SubKey 'SOFTWARE\Policies\Microsoft\Windows\SrpV2') {
        $script:Ctx.AppLocker = $true
    }
    $wdacCodeIntegrity = Read-RegistryValue -Hive HKLM `
        -SubKey 'SYSTEM\CurrentControlSet\Control\CI\Config' `
        -ValueName 'VulnerableDriverBlocklistEnable'
    if ($null -ne $wdacCodeIntegrity) {
        $script:Ctx.WDAC = $true
    }

    # Defender real-time protection. Approach: check GPO override registry
    # first (DisableRealtimeMonitoring under HKLM\SOFTWARE\Microsoft\Windows
    # Defender\Real-Time Protection — admin-readable). If absent, fall back
    # to the WinDefend / WdNisSvc service running state, which is the live
    # signal that Defender AV is actually doing realtime work.
    $dRt = Read-RegistryValue -Hive HKLM `
        -SubKey 'SOFTWARE\Microsoft\Windows Defender\Real-Time Protection' `
        -ValueName 'DisableRealtimeMonitoring'
    if ($dRt -eq 1) {
        $script:Ctx.DefenderRealtime = 'disabled (registry override)'
    } elseif ((Test-ServiceRunning -ServiceName 'WinDefend') -and
              (Test-ServiceRunning -ServiceName 'WdNisSvc')) {
        $script:Ctx.DefenderRealtime = 'enabled (WinDefend + WdNisSvc running)'
    } elseif (Test-ServiceRunning -ServiceName 'WinDefend') {
        $script:Ctx.DefenderRealtime = 'partial (WinDefend up, WdNisSvc down)'
    } else {
        $script:Ctx.DefenderRealtime = 'inactive (no WinDefend)'
    }
}

function Write-Context {
    Write-Section 'CONTEXT'

    $envLine = 'host'
    if ($script:Ctx.IsVm) {
        $envLine = "host (VM under $($script:Ctx.Hypervisor))"
    }
    Write-Info "Environment:        $envLine"
    Write-Info "OS:                 $($script:Ctx.OSName) (build $($script:Ctx.OSBuild))"
    Write-Info "PowerShell:         $($script:Ctx.PSVersion)"
    Write-Info "Language mode:      $($script:Ctx.LanguageMode)"
    Write-Info "Admin:              $($script:Ctx.IsAdmin)"

    if (-not (Test-Stealth) -and $script:Ctx.PartOfDomain) {
        Write-Info "Domain:             $($script:Ctx.DomainName)"
    }

    Write-Info "Script-block log:   $($script:Ctx.PSScriptBlockLog)"
    Write-Info "Module log:         $($script:Ctx.PSModuleLog)"
    Write-Info "Transcription:      $($script:Ctx.PSTranscription)"
    if ($script:Ctx.AmsiProviders.Count -gt 0) {
        Write-Info "AMSI providers:     $($script:Ctx.AmsiProviders.Count) registered"
    }
    if ($script:Ctx.AppLocker) { Write-Info 'AppLocker policy:   present' }
    if ($script:Ctx.WDAC)      { Write-Info 'WDAC / CI:          present' }
    Write-Info "Defender realtime:  $($script:Ctx.DefenderRealtime)"

    if ($script:Ctx.PSScriptBlockLog) {
        Write-Warn 'Script-block logging is ON — this script will be recorded in Event ID 4104 (PowerShell/Operational).'
    }
}

# =========================================================================
# Shared agent reporter
#
# Emits ONE finding PER signal. Each signal has its own inherent severity:
#   process running / driver loaded / service active → HIGH
#   install path / config registry / config file → MED
#   indirect indicator → LOW (used by detectors directly, not here)
# Returns $true if anything was emitted, $false otherwise.
# =========================================================================

function Invoke-AgentReport {
    param(
        [Parameter(Mandatory)][string]$Name,
        [System.Diagnostics.Process[]]$Processes = @(),
        [string[]]$Paths = @(),
        [hashtable[]]$Services = @(),
        [string[]]$RegistryKeys = @()
    )
    $emitted = $false

    foreach ($p in $Processes) {
        $exe = Get-ProcessExePath -Process $p
        Write-Finding -Severity HIGH -Title "$Name`: process running" -Evidence @(
            "PID:     $($p.Id)"
            "Exe:     $exe"
            "Comm:    $($p.ProcessName).exe"
        )
        $emitted = $true
    }
    foreach ($path in $Paths) {
        Write-Finding -Severity MED -Title "$Name`: install path present" -Evidence @(
            "Path:    $path"
        )
        $emitted = $true
    }
    foreach ($info in $Services) {
        if ($info.Status -eq 'Running') {
            # Live service → HIGH. Image path is informative; some installs
            # live in non-standard locations (manual zip-installs land in
            # %USERPROFILE%\Downloads\... — which our InstallPaths list
            # would miss otherwise).
            $ev = @("Service: $($info.Name)")
            if ($info.ImagePath) { $ev += "Image:   $($info.ImagePath)" }
            Write-Finding -Severity HIGH -Title "$Name`: service running" -Evidence $ev
        } else {
            # Installed but not running. Still a real artifact (persistence
            # registration, auto-start on next reboot, etc.) — MED.
            $ev = @("Service: $($info.Name)", "Status:  $($info.Status)")
            if ($info.ImagePath) { $ev += "Image:   $($info.ImagePath)" }
            Write-Finding -Severity MED -Title "$Name`: service installed (not running)" -Evidence $ev
        }
        $emitted = $true
    }
    foreach ($rk in $RegistryKeys) {
        Write-Finding -Severity MED -Title "$Name`: registry key present" -Evidence @(
            "Key:     HKLM\$rk"
        )
        $emitted = $true
    }
    return $emitted
}

# =========================================================================
# detect_classic_agents — EDR sensors and antivirus
# =========================================================================

# Internal: one product = process regex + service names + install paths.
function Test-Agent {
    param(
        [Parameter(Mandatory)][string]$Name,
        [string]$ProcessPattern = '',
        [string[]]$ServiceNames = @(),
        [string[]]$InstallPaths = @()
    )
    $procs = @()
    if ($ProcessPattern) {
        $procs = Find-ProcessByName -Pattern $ProcessPattern
    }
    $paths = Get-ExistingPath -Candidates $InstallPaths
    $svcInfos = @()
    foreach ($s in $ServiceNames) {
        $info = Get-ServiceInfo -ServiceName $s
        if ($null -ne $info) { $svcInfos += $info }
    }
    return (Invoke-AgentReport -Name $Name -Processes $procs `
                -Paths $paths -Services $svcInfos)
}

function Find-ClassicAgent {
    Write-Section 'CLASSIC AGENTS'
    $any = $false

    # Microsoft Defender for Endpoint (MDE / Sense). MDE rides on top of
    # Defender AV in client SKUs; we keep the two findings separate so the
    # operator can tell which one is actually enrolled.
    $any = (Test-Agent -Name 'Microsoft Defender for Endpoint' `
        -ProcessPattern '^(MsSense|SenseIR|SenseNdr|SenseCncProxy|SenseCM|SenseTVM)$' `
        -ServiceNames @('Sense') `
        -InstallPaths @(
            "$env:ProgramFiles\Windows Defender Advanced Threat Protection",
            "$env:ProgramData\Microsoft\Windows Defender Advanced Threat Protection"
        )) -or $any

    # Microsoft Defender Antivirus (built-in AV).
    $any = (Test-Agent -Name 'Microsoft Defender Antivirus' `
        -ProcessPattern '^(MsMpEng|NisSrv|MpDefenderCoreService|SecurityHealthService)$' `
        -ServiceNames @('WinDefend','WdNisSvc','MDCoreSvc','SecurityHealthService') `
        -InstallPaths @(
            "$env:ProgramFiles\Windows Defender",
            "$env:ProgramFiles\Microsoft Defender Core Service"
        )) -or $any

    # CrowdStrike Falcon.
    $any = (Test-Agent -Name 'CrowdStrike Falcon Sensor' `
        -ProcessPattern '^(CSFalconService|CSFalconContainer)$' `
        -ServiceNames @('CSFalconService','CSAgent') `
        -InstallPaths @(
            "$env:ProgramFiles\CrowdStrike",
            "$env:windir\System32\drivers\CSAgent.sys"
        )) -or $any

    # SentinelOne.
    $any = (Test-Agent -Name 'SentinelOne Agent' `
        -ProcessPattern '^(SentinelAgent|SentinelStaticEngine|SentinelHelperService|SentinelServiceHost|SentinelOneCx)$' `
        -ServiceNames @('SentinelAgent','SentinelHelperService','SentinelStaticEngine') `
        -InstallPaths @("$env:ProgramFiles\SentinelOne")) -or $any

    # Carbon Black (Cb Response + Cb Defense / VMware Carbon Black Cloud).
    $any = (Test-Agent -Name 'VMware Carbon Black / Cb Response' `
        -ProcessPattern '^(cb|cbcomms|RepMgr|RepMgr64|RepUtils|RepWAV|RepWSC|RepUx)$' `
        -ServiceNames @('CarbonBlack','CbDefense','CbDefenseWSC','cbsensor') `
        -InstallPaths @(
            "$env:ProgramFiles\Confer",
            "$env:ProgramFiles\CarbonBlack"
        )) -or $any

    # Cylance / BlackBerry CylancePROTECT.
    $any = (Test-Agent -Name 'Cylance PROTECT' `
        -ProcessPattern '^(CylanceSvc|CylanceUI)$' `
        -ServiceNames @('CylanceSvc') `
        -InstallPaths @("$env:ProgramFiles\Cylance")) -or $any

    # Trellix / McAfee Endpoint Security (formerly McAfee MOVE/ENS).
    $any = (Test-Agent -Name 'Trellix / McAfee Endpoint Security' `
        -ProcessPattern '^(mcshield|masvc|mfeann|mfemms|mfevtps|McAPExe|FrameworkService)$' `
        -ServiceNames @('McAfeeFramework','masvc','mfemms','mfevtp','McAfeeDLPAgentService') `
        -InstallPaths @(
            "$env:ProgramFiles\McAfee",
            "$env:ProgramFiles(x86)\McAfee",
            "$env:ProgramFiles\Trellix"
        )) -or $any

    # Trend Micro (OfficeScan / Apex One / Deep Security).
    $any = (Test-Agent -Name 'Trend Micro' `
        -ProcessPattern '^(TmListen|OfcPipeKR|PccNT|NTRtScan|TmWSCSvc|TmCCSF|ds_agent)$' `
        -ServiceNames @('TmListen','TmCCSF','TmFilter','ds_agent') `
        -InstallPaths @(
            "$env:ProgramFiles\Trend Micro",
            "$env:ProgramFiles(x86)\Trend Micro"
        )) -or $any

    # Symantec / Broadcom SEP.
    $any = (Test-Agent -Name 'Symantec / Broadcom SEP' `
        -ProcessPattern '^(ccSvcHst|smc|SmcGui|Rtvscan)$' `
        -ServiceNames @('SepMasterService','SmcService','SymCorpUI') `
        -InstallPaths @("$env:ProgramFiles\Symantec")) -or $any

    # ESET.
    $any = (Test-Agent -Name 'ESET Endpoint' `
        -ProcessPattern '^(ekrn|egui|ERAAgent)$' `
        -ServiceNames @('ekrn','ERAAgent') `
        -InstallPaths @(
            "$env:ProgramFiles\ESET",
            "$env:ProgramFiles(x86)\ESET"
        )) -or $any

    # Kaspersky.
    $any = (Test-Agent -Name 'Kaspersky Endpoint Security' `
        -ProcessPattern '^(avp|klnagent)$' `
        -ServiceNames @('AVP','klnagent') `
        -InstallPaths @(
            "$env:ProgramFiles\Kaspersky Lab",
            "$env:ProgramFiles(x86)\Kaspersky Lab"
        )) -or $any

    # Sophos.
    $any = (Test-Agent -Name 'Sophos Endpoint' `
        -ProcessPattern '^(SophosFS|SophosUI|SAVAdminService|SAVService|HitmanPro\.Alert|swc_service|swi_service)$' `
        -ServiceNames @('Sophos AutoUpdate Service','Sophos Endpoint Defense Service','SAVService','Sophos MCS Agent') `
        -InstallPaths @(
            "$env:ProgramFiles\Sophos",
            "$env:ProgramFiles(x86)\Sophos"
        )) -or $any

    # Bitdefender.
    $any = (Test-Agent -Name 'Bitdefender Endpoint' `
        -ProcessPattern '^(vsserv|vsservppl|EPSecurityService|EPProtectedService|EPUpdateService)$' `
        -ServiceNames @('EPSecurityService','EPProtectedService','EPUpdateService') `
        -InstallPaths @("$env:ProgramFiles\Bitdefender")) -or $any

    # Cybereason.
    $any = (Test-Agent -Name 'Cybereason' `
        -ProcessPattern '^(CybereasonRansomwareProtection|minionhost|ExecutionPreventer|CybereasonActiveProbe)$' `
        -ServiceNames @('CybereasonRansomwareProtection','CybereasonActiveProbe','ExecutionPreventer') `
        -InstallPaths @("$env:ProgramFiles\Cybereason")) -or $any

    # Tanium Client.
    $any = (Test-Agent -Name 'Tanium Client' `
        -ProcessPattern '^(TaniumClient|TaniumCX)$' `
        -ServiceNames @('Tanium Client') `
        -InstallPaths @(
            "$env:ProgramFiles\Tanium",
            "$env:ProgramFiles(x86)\Tanium"
        )) -or $any

    # Palo Alto Cortex XDR.
    $any = (Test-Agent -Name 'Palo Alto Cortex XDR' `
        -ProcessPattern '^(cyserver|cytool|CyveraService|CyveraConsole)$' `
        -ServiceNames @('cyserver','CyveraService') `
        -InstallPaths @(
            "$env:ProgramFiles\Palo Alto Networks",
            "$env:ProgramFiles(x86)\Palo Alto Networks"
        )) -or $any

    # Elastic Endpoint Agent (Endgame).
    $any = (Test-Agent -Name 'Elastic Endpoint Agent' `
        -ProcessPattern '^(elastic-endpoint|elastic-agent)$' `
        -ServiceNames @('ElasticEndpoint','Elastic Agent') `
        -InstallPaths @("$env:ProgramFiles\Elastic")) -or $any

    # osquery (Windows port — fleet/Kolide endpoint).
    $any = (Test-Agent -Name 'osquery' `
        -ProcessPattern '^osqueryd$' `
        -ServiceNames @('osqueryd') `
        -InstallPaths @(
            "$env:ProgramFiles\osquery",
            "$env:ProgramData\osquery"
        )) -or $any

    # F-Secure / WithSecure.
    $any = (Test-Agent -Name 'F-Secure / WithSecure' `
        -ProcessPattern '^(fshoster|fsav32|fssm32|fsma32)$' `
        -ServiceNames @('F-Secure Gatekeeper Handler Starter','FSDFWD') `
        -InstallPaths @("$env:ProgramFiles\F-Secure")) -or $any

    if (-not $any) { Write-Info 'No classic agents detected.' }
}

# =========================================================================
# detect_log_forwarding — WEF + 3rd-party log shippers
# =========================================================================

function Find-LogForwarding {
    Write-Section 'LOG FORWARDING'
    $any = $false

    # Windows Event Forwarding (built-in). Subscription targets live at:
    #   HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
    $wefKey = 'SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
    if (Test-RegistryKey -Hive HKLM -SubKey $wefKey) {
        try {
            $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($wefKey)
            if ($null -ne $key) {
                $vals = @($key.GetValueNames())
                $targets = @()
                foreach ($v in $vals) {
                    $val = $key.GetValue($v)
                    if (-not [string]::IsNullOrEmpty("$val")) { $targets += "$val" }
                }
                $key.Close()
                if ($targets.Count -gt 0) {
                    foreach ($t in $targets) {
                        Write-Finding -Severity HIGH -Title 'Windows Event Forwarding (WEF) configured' -Evidence @(
                            "Target:  $t"
                            "Reg:     HKLM\$wefKey"
                        )
                        $any = $true
                    }
                }
            }
        } catch { Write-Dbg "swallowed: $($_.Exception.Message)" }
    }
    # Forwarder service status.
    if (Test-ServiceRunning -ServiceName 'Wecsvc') {
        Write-Finding -Severity HIGH -Title 'Windows Event Collector service running' -Evidence @(
            'Service: Wecsvc (collector role — this machine RECEIVES events)'
        )
        $any = $true
    }
    if (Test-ServiceRunning -ServiceName 'WinRM') {
        # WinRM is a prerequisite for being a WEF source (push) or for being collected from.
        Write-Finding -Severity LOW -Title 'WinRM service running' -Evidence @(
            'Service: WinRM (precondition for WEF push/pull subscriptions and PSRemoting)'
        )
        $any = $true
    }

    # Splunk Universal Forwarder.
    $any = (Test-Agent -Name 'Splunk Universal Forwarder' `
        -ProcessPattern '^splunkd$' `
        -ServiceNames @('SplunkForwarder','SplunkUniversalForwarder') `
        -InstallPaths @(
            "$env:ProgramFiles\SplunkUniversalForwarder",
            "$env:ProgramFiles(x86)\SplunkUniversalForwarder"
        )) -or $any

    # NXLog.
    $any = (Test-Agent -Name 'NXLog' `
        -ProcessPattern '^nxlog$' `
        -ServiceNames @('nxlog') `
        -InstallPaths @(
            "$env:ProgramFiles\nxlog",
            "$env:ProgramFiles(x86)\nxlog"
        )) -or $any

    # Elastic Winlogbeat.
    $any = (Test-Agent -Name 'Elastic Winlogbeat' `
        -ProcessPattern '^winlogbeat$' `
        -ServiceNames @('winlogbeat') `
        -InstallPaths @(
            "$env:ProgramFiles\Elastic\Beats\winlogbeat",
            "$env:ProgramData\Elastic\Beats\winlogbeat"
        )) -or $any

    # Elastic Filebeat (yes, runs on Windows too).
    $any = (Test-Agent -Name 'Elastic Filebeat' `
        -ProcessPattern '^filebeat$' `
        -ServiceNames @('filebeat') `
        -InstallPaths @("$env:ProgramFiles\Elastic\Beats\filebeat")) -or $any

    # Elastic Agent (8.x — replaces individual Beats).
    $any = (Test-Agent -Name 'Elastic Agent' `
        -ProcessPattern '^elastic-agent$' `
        -ServiceNames @('Elastic Agent') `
        -InstallPaths @("$env:ProgramFiles\Elastic\Agent")) -or $any

    # KIWI / Snare / other syslog forwarders.
    $any = (Test-Agent -Name 'Snare for Windows' `
        -ProcessPattern '^SnareCore$' `
        -ServiceNames @('SnareCore') `
        -InstallPaths @("$env:ProgramFiles\InterSect Alliance\SnareCore")) -or $any

    $any = (Test-Agent -Name 'Kiwi Syslog Server' `
        -ProcessPattern '^Syslogd_Service$' `
        -ServiceNames @('Kiwi Syslog Server') `
        -InstallPaths @("$env:ProgramFiles\Syslogd")) -or $any

    if (-not $any) { Write-Info 'No log forwarders detected.' }
}

# =========================================================================
# detect_audit_policy — Advanced Audit Policy + PowerShell logging
# =========================================================================

function Find-AuditPolicy {
    Write-Section 'AUDIT POLICY'
    $any = $false

    # Local Advanced Audit Policy lives in:
    #   %SystemRoot%\System32\GroupPolicy\Machine\Microsoft\Windows NT\Audit\audit.csv
    # GPO-pushed policy lives in:
    #   %SystemRoot%\System32\Audit\PerUserAuditing.audit (binary)
    #   %SystemRoot%\System32\Audit\audit.csv (LSA stores effective policy here)
    $localAuditCsv = "$env:windir\System32\GroupPolicy\Machine\Microsoft\Windows NT\Audit\audit.csv"
    if (Test-Path -LiteralPath $localAuditCsv -ErrorAction SilentlyContinue) {
        try {
            $rows = @(Import-Csv -LiteralPath $localAuditCsv -ErrorAction Stop)
            $enabled = $rows | Where-Object {
                $_.PSObject.Properties.Match('Inclusion Setting') -and
                $_.'Inclusion Setting' -and
                $_.'Inclusion Setting' -ne 'No Auditing'
            }
            if ($enabled.Count -gt 0) {
                $samples = $enabled | Select-Object -First 4 | ForEach-Object {
                    "$($_.Subcategory) → $($_.'Inclusion Setting')"
                }
                $ev = @("File:    $localAuditCsv", "Active:  $($enabled.Count) subcategories")
                foreach ($s in $samples) { $ev += "Sample:  $s" }
                Write-Finding -Severity HIGH -Title 'Local Advanced Audit Policy active' -Evidence $ev
                $any = $true
            }
        } catch {
            Write-Dbg "audit.csv parse failed: $($_.Exception.Message)"
        }
    }

    # ProcessCreationIncludeCmdLine — important; with cmdline in 4688 you
    # lose covert exec paths.
    $cmdlineAudit = Read-RegistryValue -Hive HKLM `
        -SubKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' `
        -ValueName 'ProcessCreationIncludeCmdLine_Enabled'
    if ($cmdlineAudit -eq 1) {
        Write-Finding -Severity HIGH -Title 'Process creation auditing INCLUDES command line (4688)' -Evidence @(
            'Reg:     HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled = 1'
        )
        $any = $true
    }

    # PowerShell logging — already gathered in context, but emit as findings
    # so they show up in the section's "what's monitoring me" list.
    if ($script:Ctx.PSScriptBlockLog) {
        Write-Finding -Severity HIGH -Title 'PowerShell script-block logging enabled (4104)' -Evidence @(
            'Reg:     HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging = 1'
        )
        $any = $true
    }
    if ($script:Ctx.PSModuleLog) {
        Write-Finding -Severity MED -Title 'PowerShell module logging enabled (4103)' -Evidence @(
            'Reg:     HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\EnableModuleLogging = 1'
        )
        $any = $true
    }
    if ($script:Ctx.PSTranscription) {
        $tDir = Read-RegistryValue -Hive HKLM `
            -SubKey 'SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' `
            -ValueName 'OutputDirectory'
        $ev = @('Reg:     HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription\EnableTranscripting = 1')
        if ($null -ne $tDir) { $ev += "Output:  $tDir" }
        Write-Finding -Severity HIGH -Title 'PowerShell transcription enabled' -Evidence $ev
        $any = $true
    }

    # LSA Protected Process (PPL).
    $ppl = Read-RegistryValue -Hive HKLM `
        -SubKey 'SYSTEM\CurrentControlSet\Control\Lsa' -ValueName 'RunAsPPL'
    if ($ppl -eq 1 -or $ppl -eq 2) {
        Write-Finding -Severity MED -Title 'LSA Protection (RunAsPPL) enabled' -Evidence @(
            "Reg:     HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL = $ppl"
            'Effect:  blocks lsass injection / credential theft via standard handles'
        )
        $any = $true
    }

    # Credential Guard.
    $cg = Read-RegistryValue -Hive HKLM `
        -SubKey 'SYSTEM\CurrentControlSet\Control\LSA' -ValueName 'LsaCfgFlags'
    if ($null -ne $cg -and $cg -ne 0) {
        Write-Finding -Severity MED -Title 'Credential Guard configured' -Evidence @(
            "Reg:     HKLM\SYSTEM\CurrentControlSet\Control\LSA\LsaCfgFlags = $cg"
        )
        $any = $true
    }

    if (-not $any) { Write-Info 'No active audit / logging policy detected.' }
}

# =========================================================================
# detect_sysmon — Windows analog to Linux eBPF detector
# =========================================================================

function Find-Sysmon {
    Write-Section 'SYSMON / ETW MONITORING'
    $any = $false

    # Process (both names — 32-bit and 64-bit installer).
    foreach ($name in @('Sysmon','Sysmon64')) {
        foreach ($p in (Find-ProcessByName -Pattern "^$name$")) {
            Write-Finding -Severity HIGH -Title 'Sysmon: process running' -Evidence @(
                "PID:     $($p.Id)"
                "Exe:     $(Get-ProcessExePath -Process $p)"
                "Comm:    $($p.ProcessName).exe"
            )
            $any = $true
        }
    }

    # Driver registration.
    foreach ($drv in @('SysmonDrv','Sysmon','Sysmon64')) {
        $regSub = "SYSTEM\CurrentControlSet\Services\$drv"
        if (Test-RegistryKey -Hive HKLM -SubKey $regSub) {
            $img = Read-RegistryValue -Hive HKLM -SubKey $regSub -ValueName 'ImagePath'
            $start = Read-RegistryValue -Hive HKLM -SubKey $regSub -ValueName 'Start'
            Write-Finding -Severity HIGH -Title 'Sysmon: driver / service registered' -Evidence @(
                "Reg:     HKLM\$regSub"
                "Image:   $img"
                "Start:   $start (0=boot,1=system,2=auto,3=manual,4=disabled)"
            )
            $any = $true
        }
    }

    # Operational log presence — only in non-stealth, since Get-WinEvent
    # via -ListLog touches the EventLog service.
    if (Test-Standard) {
        try {
            $log = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction Stop
            if ($null -ne $log) {
                Write-Finding -Severity HIGH -Title 'Sysmon: operational event log present' -Evidence @(
                    'Log:     Microsoft-Windows-Sysmon/Operational'
                    "Records: $($log.RecordCount)"
                    "Enabled: $($log.IsEnabled)"
                )
                $any = $true
            }
        } catch {
            Write-Dbg "Sysmon log probe: $($_.Exception.Message)"
        }
    }

    # ETW autologger sessions — these are the kernel-side trace sessions
    # that start at boot. The key is HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger\.
    # NOTE: enumerating subkeys here requires admin on most stock Windows
    # builds. Reading the parent key may succeed (Test-RegistryKey passes)
    # while GetSubKeyNames() still fails or returns an empty list under a
    # standard user token. We surface that explicitly instead of silently
    # claiming nothing was found.
    $autoKey = 'SYSTEM\CurrentControlSet\Control\WMI\Autologger'
    $autoReadable = $false
    $autoFound = $false
    if (Test-RegistryKey -Hive HKLM -SubKey $autoKey) {
        try {
            $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($autoKey)
            if ($null -ne $key) {
                $sessions = @($key.GetSubKeyNames())
                $key.Close()
                $autoReadable = $true
                $watch = @(
                    'DefenderAuditLogger',
                    'DefenderApiLogger',
                    'MDIngressLog',
                    'MDIngressLogX',
                    'MicrosoftSecurityClient_OOBE',
                    'MicrosoftMonitoringAgentTelemetry',
                    'SysmonSession',
                    'EtwForSentinelOne',
                    'CrowdStrike-Falcon-Sensor-Logger'
                )
                foreach ($s in $sessions) {
                    foreach ($w in $watch) {
                        if ($s -like "*$w*") {
                            Write-Finding -Severity MED -Title "ETW autologger session: $s" -Evidence @(
                                "Reg:     HKLM\$autoKey\$s"
                            )
                            $any = $true
                            $autoFound = $true
                        }
                    }
                }
            }
        } catch { Write-Dbg "autologger enum failed: $($_.Exception.Message)" }
    }
    if (-not $autoReadable -and -not (Test-Admin)) {
        Write-Info 'ETW autologger registry not readable — re-run elevated for full visibility.'
    } elseif ($autoReadable -and -not $autoFound) {
        Write-Dbg 'autologger key readable but no watched sessions matched'
    }

    if (-not $any) { Write-Info 'No Sysmon / EDR-class ETW autologger detected.' }
}

# =========================================================================
# detect_scheduled_tasks — persistence + outbound HTTP
# =========================================================================

function Find-ScheduledTask {
    Write-Section 'SCHEDULED TASKS'
    $any = $false

    # In stealth we skip Get-ScheduledTask (CIM-backed). Instead we walk
    # the on-disk XML store at %SystemRoot%\System32\Tasks\ directly.
    $tasksRoot = "$env:windir\System32\Tasks"
    if (-not (Test-Path -LiteralPath $tasksRoot -ErrorAction SilentlyContinue)) {
        Write-Info 'Tasks directory not accessible.'
        return
    }

    $suspectRegex = '(curl|wget|Invoke-WebRequest|Invoke-RestMethod|bitsadmin|certutil\s+-urlcache|Net\.WebClient|powershell\s+-enc|powershell\s+-e\s|FromBase64String)'

    try {
        # Recursive enum is fine — these XML files are small.
        $xmls = Get-ChildItem -LiteralPath $tasksRoot -Recurse -File `
                    -ErrorAction SilentlyContinue
    } catch {
        Write-Info "Tasks enumeration failed: $($_.Exception.Message)"
        return
    }

    foreach ($f in $xmls) {
        try {
            $txt = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction Stop
        } catch { continue }
        $m = [regex]::Match($txt, $suspectRegex, 'IgnoreCase')
        if ($m.Success) {
            $context = ($txt -split '\r?\n') | Where-Object {
                $_ -match $suspectRegex
            } | Select-Object -First 2
            $ev = @("File:    $($f.FullName)")
            foreach ($c in $context) {
                $line = $c.Trim()
                if ($line.Length -gt 160) { $line = $line.Substring(0,160) + '…' }
                $ev += "Match:   $line"
            }
            Write-Finding -Severity MED -Title 'Scheduled task invokes outbound HTTP tool' -Evidence $ev
            $any = $true
        }
    }

    if (-not $any) { Write-Info 'No scheduled tasks invoke outbound HTTP / encoded payload.' }
}

# =========================================================================
# detect_network_conns — established connections to typical SIEM ports
# =========================================================================

# Decimal port to friendly label.
function Get-SiemPortLabel {
    param([Parameter(Mandatory)][int]$Port)
    switch ($Port) {
        514     { 'syslog' }
        601     { 'syslog (RFC 5424 TCP)' }
        1514    { 'Wazuh manager' }
        1515    { 'Wazuh enrollment' }
        5044    { 'Logstash beats input' }
        5985    { 'WinRM (HTTP)' }
        5986    { 'WinRM (HTTPS)' }
        6514    { 'syslog TLS' }
        8089    { 'Splunk mgmt' }
        9200    { 'Elasticsearch' }
        9243    { 'Elasticsearch (cloud)' }
        9997    { 'Splunk forwarding' }
        24224   { 'Fluentd' }
        2003    { 'Graphite' }
        4317    { 'OpenTelemetry gRPC' }
        4318    { 'OpenTelemetry HTTP' }
        default { 'SIEM/observability port' }
    }
}

function Find-NetworkConnection {
    Write-Section 'NETWORK CONNECTIONS'

    if (Test-Stealth) {
        Write-Info 'Skipped in stealth mode (would invoke Get-NetTCPConnection / CIM).'
        return
    }

    $conns = @()
    try {
        $conns = @(Get-NetTCPConnection -State Established -ErrorAction Stop)
    } catch {
        Write-Info "Get-NetTCPConnection failed: $($_.Exception.Message)"
        return
    }

    $any = $false
    foreach ($c in $conns) {
        if ($script:SiemPorts -notcontains [int]$c.RemotePort) { continue }
        $label = Get-SiemPortLabel -Port ([int]$c.RemotePort)
        $procInfo = '(no process info)'
        try {
            $p = [System.Diagnostics.Process]::GetProcessById([int]$c.OwningProcess)
            if ($null -ne $p) {
                $exe = Get-ProcessExePath -Process $p
                $procInfo = "$exe (PID $($p.Id), comm=$($p.ProcessName).exe)"
            }
        } catch { Write-Dbg "swallowed: $($_.Exception.Message)" }
        Write-Finding -Severity MED -Title "Outbound connection ($label)" -Evidence @(
            "Peer:    $($c.RemoteAddress):$($c.RemotePort)"
            "Local:   $($c.LocalAddress):$($c.LocalPort)"
            "Process: $procInfo"
        )
        $any = $true
    }

    if (-not $any) { Write-Info 'No outbound connections on SIEM-typical ports.' }
}

# =========================================================================
# detect_cloud_agents — cloud-vendor telemetry shippers
# =========================================================================

function Find-CloudAgent {
    Write-Section 'CLOUD TELEMETRY AGENTS'
    $any = $false

    # AWS CloudWatch Agent.
    $any = (Test-Agent -Name 'AWS CloudWatch Agent' `
        -ProcessPattern '^amazon-cloudwatch-agent$' `
        -ServiceNames @('AmazonCloudWatchAgent') `
        -InstallPaths @("$env:ProgramFiles\Amazon\AmazonCloudWatchAgent")) -or $any

    # Azure Monitor Agent (AMA) + legacy MMA.
    $any = (Test-Agent -Name 'Azure Monitor Agent / MMA' `
        -ProcessPattern '^(MonAgentLauncher|MonAgentCore|MonAgentManager|HealthService|HealthServiceHost)$' `
        -ServiceNames @('AzureMonitorAgent','HealthService') `
        -InstallPaths @(
            "$env:ProgramFiles\Azure Monitor Agent",
            "$env:ProgramFiles\Microsoft Monitoring Agent"
        )) -or $any

    # Datadog Agent.
    $any = (Test-Agent -Name 'Datadog Agent' `
        -ProcessPattern '^(agent|datadog-agent|trace-agent|process-agent|system-probe)$' `
        -ServiceNames @('datadogagent','datadog-trace-agent','datadog-process-agent') `
        -InstallPaths @("$env:ProgramFiles\Datadog\Datadog Agent")) -or $any

    # New Relic Infrastructure.
    $any = (Test-Agent -Name 'New Relic Infrastructure' `
        -ProcessPattern '^newrelic-infra$' `
        -ServiceNames @('newrelic-infra') `
        -InstallPaths @("$env:ProgramFiles\New Relic\newrelic-infra")) -or $any

    # OpenTelemetry Collector.
    $any = (Test-Agent -Name 'OpenTelemetry Collector' `
        -ProcessPattern '^(otelcol|otelcol-contrib|splunk-otel-collector)$' `
        -ServiceNames @('splunk-otel-collector','otelcol') `
        -InstallPaths @(
            "$env:ProgramFiles\Splunk\OpenTelemetry Collector",
            "$env:ProgramFiles\OpenTelemetry Collector"
        )) -or $any

    # Google Cloud Ops Agent (less common on Windows; some users run it).
    $any = (Test-Agent -Name 'Google Cloud Ops Agent' `
        -ProcessPattern '^(google-cloud-ops-agent-engine|fluent-bit|otelopscol)$' `
        -ServiceNames @('google-cloud-ops-agent','google-cloud-ops-agent-fluent-bit') `
        -InstallPaths @("$env:ProgramFiles\Google\Cloud Operations\Ops Agent")) -or $any

    if (-not $any) { Write-Info 'No cloud telemetry agents detected.' }
}

# =========================================================================
# Help / version
# =========================================================================

function Show-Help {
@"
htaudit.ps1 v$($script:HtauditVersion) — Windows host telemetry auditor

Usage: .\htaudit.ps1 [-Stealth | -Standard | -Full]

MODES (mutually exclusive; default: -Standard):
  -Stealth    Skip CIM-backed cmdlets (Get-NetTCPConnection, Get-WinEvent)
              and identity disclosure (no Running-as / Hostname / USERDNSDOMAIN
              reads). Quietest audit.
  -Standard   Default. Adds Get-NetTCPConnection, Get-WinEvent -ListLog,
              Advanced Audit Policy CSV parsing.
  -Full       Requires Administrator. Same probes as Standard but registry
              and tracefs reads remain unrestricted (ETW sessions, deep keys).

  -Help       Show this help and exit.
  -Version    Print version and exit.

All modes are native — no external binaries (no whoami / hostname / netstat /
wmic / sc / auditctl), only built-in cmdlets, .NET API, and registry reads.

DETECTORS (always all of them):
  classic_agents    Defender ATP, Defender AV, CrowdStrike Falcon,
                    SentinelOne, Carbon Black, Cylance, Trellix/McAfee,
                    Trend Micro, Symantec/SEP, ESET, Kaspersky, Sophos,
                    Bitdefender, Cybereason, Tanium, Cortex XDR,
                    Elastic Endpoint, osquery, F-Secure
  log_forwarding    Windows Event Forwarding, WinRM, Splunk UF, NXLog,
                    Winlogbeat, Filebeat, Elastic Agent, Snare, Kiwi
  audit_policy      Advanced Audit Policy CSV, ProcessCreation cmdline,
                    PS ScriptBlock/Module/Transcription logging,
                    LSA PPL, Credential Guard
  sysmon            Sysmon process, driver, operational log, ETW
                    autologger sessions
  scheduled_tasks   Walks %SystemRoot%\System32\Tasks for outbound HTTP
                    (curl/wget/Invoke-WebRequest/bitsadmin/certutil) and
                    encoded PowerShell payloads
  network_conns     Established conns to SIEM ports (5044/8089/9997/...)
  cloud_agents      AWS CloudWatch, Azure Monitor (AMA/MMA), Datadog,
                    New Relic, OpenTelemetry Collector, GCP Ops Agent

Output: plain text to stdout. To save:
  .\htaudit.ps1 | Out-File -Encoding utf8 report.txt

Examples:
  .\htaudit.ps1
  .\htaudit.ps1 -Stealth
  .\htaudit.ps1 -Full

"@
}

# =========================================================================
# Main
# =========================================================================

function Invoke-Detector {
    param([Parameter(Mandatory)][string]$Name)
    Write-Dbg "running detector: $Name"
    switch ($Name) {
        'classic_agents'  { Find-ClassicAgent }
        'log_forwarding'  { Find-LogForwarding }
        'audit_policy'    { Find-AuditPolicy }
        'sysmon'          { Find-Sysmon }
        'scheduled_tasks' { Find-ScheduledTask }
        'network_conns'   { Find-NetworkConnection }
        'cloud_agents'    { Find-CloudAgent }
        default           { Write-Warn "unknown detector: $Name" }
    }
}

function Invoke-Main {
    if ($Version) {
        [Console]::WriteLine("htaudit.ps1 $($script:HtauditVersion) ($($script:HtauditPlatform))")
        return
    }
    if ($Help) {
        Show-Help
        return
    }

    # Mutual exclusion: only one of -Stealth / -Standard / -Full.
    $modeCount = [int]$Stealth.IsPresent + [int]$Standard.IsPresent + [int]$Full.IsPresent
    if ($modeCount -gt 1) {
        [Console]::Error.WriteLine('[!] -Stealth, -Standard and -Full are mutually exclusive')
        exit 2
    }

    # Derive script:Mode from the active switch (default: standard).
    if     ($Stealth) { $script:Mode = 'stealth' }
    elseif ($Full)    { $script:Mode = 'full' }
    else              { $script:Mode = 'standard' }

    # -Full without admin -> warn + fall back to standard.
    if ($script:Mode -eq 'full' -and -not (Test-Admin)) {
        [Console]::Error.WriteLine('[!] -Full requires Administrator; falling back to -Standard')
        $script:Mode = 'standard'
    }

    Write-Banner

    Write-Info "Mode:         $script:Mode"
    Write-Info "Started:      $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    # Identity header — stealth-gated.
    if (-not (Test-Stealth)) {
        $uName  = $env:USERNAME
        $uLabel = if ((Test-Admin)) { "$uName (Administrator)" } else { $uName }
        Write-Info "Running as:   $uLabel"
        Write-Info "Hostname:     $env:COMPUTERNAME"
    }

    Resolve-EnvironmentContext
    Resolve-CapabilityContext
    Write-Context

    foreach ($d in $script:AllDetectors) {
        Invoke-Detector -Name $d
    }
}

Invoke-Main
