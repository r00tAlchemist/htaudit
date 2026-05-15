#Requires -Version 5.1
<#
.SYNOPSIS
    htaudit — Windows host telemetry auditor.

.DESCRIPTION
    Read-only audit of EDR sensors, log forwarders, Sysmon / ETW
    autologgers, audit policy, scheduled tasks, outbound SIEM-port
    connections, and cloud telemetry agents.

.PARAMETER Stealth
    Skip CIM-backed cmdlets and identity disclosure.

.PARAMETER Standard
    Default. Adds Get-NetTCPConnection and audit-policy CSV parsing.

.PARAMETER Full
    Requires Administrator. Same probes, full registry access.

.PARAMETER Help
    Show help and exit.

.PARAMETER Version
    Print version and exit.

.EXAMPLE
    .\htaudit.ps1 -Stealth
#>

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
    Justification = '[Console]::WriteLine, not Write-Host. Pipeline-clean.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
    Justification = 'Switches read by helpers via implicit scope chain.')]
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

# Force UTF-8 stdout — PS 5.1 default is CP1252, which mangles box-drawing
# chars when piped to a file or another process.
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $OutputEncoding = [System.Text.Encoding]::UTF8
} catch { }

# `powershell.exe -NoProfile -File` doesn't auto-load System.ServiceProcess.
# Without this, Test-ServiceRunning silently returns false because the
# `New-Object ServiceController` constructor throws "type not found".
try { Add-Type -AssemblyName System.ServiceProcess -ErrorAction Stop } catch { }

# =========================================================================
# Constants
# =========================================================================

$script:HtauditVersion  = '0.1.0'
$script:HtauditPlatform = 'windows'

$script:AllDetectors = @(
    'classic_agents',
    'log_forwarding',
    'audit_policy',
    'sysmon',
    'scheduled_tasks',
    'network_conns',
    'cloud_agents'
)

$script:SiemPorts = @(
    514, 601, 1514, 1515, 5044, 5985, 5986, 6514,
    8089, 9200, 9243, 9997, 24224, 2003, 4317, 4318
)

$script:SectionWidth = 60

$script:Ctx = [pscustomobject]@{
    Env                = 'host'
    IsAdmin            = $false
    IsVm               = $false
    Hypervisor         = 'none'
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
# Banner / output helpers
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
    # Opt-in via HTAUDIT_DEBUG=1.
    if ($env:HTAUDIT_DEBUG) {
        [Console]::Error.WriteLine("[v] $Message")
    }
}

function Write-Section {
    param([Parameter(Mandatory)][string]$Name)
    $consumed = 4 + $Name.Length + 1
    $fillLen  = [Math]::Max(0, $script:SectionWidth - $consumed)
    $fill     = '═' * $fillLen
    [Console]::WriteLine('')
    [Console]::WriteLine("═══ $Name $fill")
    [Console]::WriteLine('')
}

function Write-Finding {
    param(
        [Parameter(Mandatory)][ValidateSet('HIGH','MED','LOW')][string]$Severity,
        [Parameter(Mandatory)][string]$Title,
        [string[]]$Evidence = @()
    )
    # Pad severity tag to 9 chars so titles align with the tree column.
    $pad = switch ($Severity) {
        'HIGH'  { '   ' }
        default { '    ' }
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

function Test-Admin {
    $id  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr  = New-Object Security.Principal.WindowsPrincipal($id)
    return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# =========================================================================
# Native primitives — .NET / registry / fs, no Get-Process / Get-Service.
# =========================================================================

function Get-AllProcess {
    try { return [System.Diagnostics.Process]::GetProcesses() }
    catch { return @() }
}

function Find-ProcessByName {
    param([Parameter(Mandatory)][string]$Pattern)
    $hits = @()
    foreach ($p in (Get-AllProcess)) {
        try {
            if ($p.ProcessName -match $Pattern) { $hits += $p }
        } catch { }
    }
    return $hits
}

function Get-ProcessExePath {
    param([Parameter(Mandatory)][System.Diagnostics.Process]$Process)
    try { return $Process.MainModule.FileName }
    catch { return '(no module access)' }
}

# Returns @{ Name; Status; ImagePath } or $null if the service isn't
# registered. ServiceController doesn't expose ImagePath, so we read it
# from the registry directly.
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

function Test-ServiceRunning {
    param([Parameter(Mandatory)][string]$ServiceName)
    $info = Get-ServiceInfo -ServiceName $ServiceName
    return ($null -ne $info -and $info.Status -eq 'Running')
}

function Get-ExistingPath {
    param([Parameter(Mandatory)][string[]]$Candidates)
    $out = @()
    foreach ($p in $Candidates) {
        if (Test-Path -LiteralPath $p -ErrorAction SilentlyContinue) { $out += $p }
    }
    return $out
}

# Microsoft.Win32 API direct — no Get-ItemProperty cmdlet trail.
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
    $script:Ctx.IsAdmin = Test-Admin

    $hvProcs = @{
        'VBoxService'       = 'virtualbox'
        'VBoxTray'          = 'virtualbox'
        'vmtoolsd'          = 'vmware'
        'vm3dservice'       = 'vmware'
        'qemu-ga'           = 'qemu'
        'prl_tools_service' = 'parallels'
    }
    foreach ($p in (Get-AllProcess)) {
        try {
            $n = $p.ProcessName
            if ($hvProcs.ContainsKey($n)) {
                $script:Ctx.IsVm       = $true
                $script:Ctx.Hypervisor = $hvProcs[$n]
                break
            }
        } catch { }
    }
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

    # Domain membership disclosed only outside stealth — USERDNSDOMAIN /
    # Tcpip\Parameters\Domain reads are themselves identity signals.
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

    try { $script:Ctx.OSBuild = [System.Environment]::OSVersion.Version.Build } catch { }
    $prodName = Read-RegistryValue -Hive HKLM `
        -SubKey 'SOFTWARE\Microsoft\Windows NT\CurrentVersion' `
        -ValueName 'ProductName'
    if ($null -ne $prodName) { $script:Ctx.OSName = "$prodName" }
}

function Resolve-CapabilityContext {
    $script:Ctx.LanguageMode = $ExecutionContext.SessionState.LanguageMode.ToString()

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

    $amsiKey = 'SOFTWARE\Microsoft\AMSI\Providers'
    if (Test-RegistryKey -Hive HKLM -SubKey $amsiKey) {
        try {
            $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($amsiKey)
            if ($null -ne $key) {
                $script:Ctx.AmsiProviders = @($key.GetSubKeyNames())
                $key.Close()
            }
        } catch { }
    }


    if (Test-RegistryKey -Hive HKLM -SubKey 'SOFTWARE\Policies\Microsoft\Windows\SrpV2') {
        $script:Ctx.AppLocker = $true
    }
    $wdacCodeIntegrity = Read-RegistryValue -Hive HKLM `
        -SubKey 'SYSTEM\CurrentControlSet\Control\CI\Config' `
        -ValueName 'VulnerableDriverBlocklistEnable'
    if ($null -ne $wdacCodeIntegrity) {
        $script:Ctx.WDAC = $true
    }

    # Defender realtime — GPO override first, then live service state.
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
# Shared reporter
# =========================================================================

# Emits one finding per signal. Severity by signal type:
#   running process / loaded driver / active service → HIGH
#   install path / config file / registry key       → MED
# Returns $true if anything was emitted.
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
            $ev = @("Service: $($info.Name)")
            if ($info.ImagePath) { $ev += "Image:   $($info.ImagePath)" }
            Write-Finding -Severity HIGH -Title "$Name`: service running" -Evidence $ev
        } else {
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
# Detectors
# =========================================================================

# One product = process regex + service names + install paths.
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

    # MDE and Defender AV are reported separately so the operator can tell
    # which one is actually enrolled — MDE rides on top of AV in client SKUs.
    $any = (Test-Agent -Name 'Microsoft Defender for Endpoint' `
        -ProcessPattern '^(MsSense|SenseIR|SenseNdr|SenseCncProxy|SenseCM|SenseTVM)$' `
        -ServiceNames @('Sense') `
        -InstallPaths @(
            "$env:ProgramFiles\Windows Defender Advanced Threat Protection",
            "$env:ProgramData\Microsoft\Windows Defender Advanced Threat Protection"
        )) -or $any

    $any = (Test-Agent -Name 'Microsoft Defender Antivirus' `
        -ProcessPattern '^(MsMpEng|NisSrv|MpDefenderCoreService|SecurityHealthService)$' `
        -ServiceNames @('WinDefend','WdNisSvc','MDCoreSvc','SecurityHealthService') `
        -InstallPaths @(
            "$env:ProgramFiles\Windows Defender",
            "$env:ProgramFiles\Microsoft Defender Core Service"
        )) -or $any

    $any = (Test-Agent -Name 'CrowdStrike Falcon Sensor' `
        -ProcessPattern '^(CSFalconService|CSFalconContainer)$' `
        -ServiceNames @('CSFalconService','CSAgent') `
        -InstallPaths @(
            "$env:ProgramFiles\CrowdStrike",
            "$env:windir\System32\drivers\CSAgent.sys"
        )) -or $any

    $any = (Test-Agent -Name 'SentinelOne Agent' `
        -ProcessPattern '^(SentinelAgent|SentinelStaticEngine|SentinelHelperService|SentinelServiceHost|SentinelOneCx)$' `
        -ServiceNames @('SentinelAgent','SentinelHelperService','SentinelStaticEngine') `
        -InstallPaths @("$env:ProgramFiles\SentinelOne")) -or $any

    $any = (Test-Agent -Name 'VMware Carbon Black / Cb Response' `
        -ProcessPattern '^(cb|cbcomms|RepMgr|RepMgr64|RepUtils|RepWAV|RepWSC|RepUx)$' `
        -ServiceNames @('CarbonBlack','CbDefense','CbDefenseWSC','cbsensor') `
        -InstallPaths @(
            "$env:ProgramFiles\Confer",
            "$env:ProgramFiles\CarbonBlack"
        )) -or $any

    $any = (Test-Agent -Name 'Cylance PROTECT' `
        -ProcessPattern '^(CylanceSvc|CylanceUI)$' `
        -ServiceNames @('CylanceSvc') `
        -InstallPaths @("$env:ProgramFiles\Cylance")) -or $any

    $any = (Test-Agent -Name 'Trellix / McAfee Endpoint Security' `
        -ProcessPattern '^(mcshield|masvc|mfeann|mfemms|mfevtps|McAPExe|FrameworkService)$' `
        -ServiceNames @('McAfeeFramework','masvc','mfemms','mfevtp','McAfeeDLPAgentService') `
        -InstallPaths @(
            "$env:ProgramFiles\McAfee",
            "$env:ProgramFiles(x86)\McAfee",
            "$env:ProgramFiles\Trellix"
        )) -or $any

    $any = (Test-Agent -Name 'Trend Micro' `
        -ProcessPattern '^(TmListen|OfcPipeKR|PccNT|NTRtScan|TmWSCSvc|TmCCSF|ds_agent)$' `
        -ServiceNames @('TmListen','TmCCSF','TmFilter','ds_agent') `
        -InstallPaths @(
            "$env:ProgramFiles\Trend Micro",
            "$env:ProgramFiles(x86)\Trend Micro"
        )) -or $any

    $any = (Test-Agent -Name 'Symantec / Broadcom SEP' `
        -ProcessPattern '^(ccSvcHst|smc|SmcGui|Rtvscan)$' `
        -ServiceNames @('SepMasterService','SmcService','SymCorpUI') `
        -InstallPaths @("$env:ProgramFiles\Symantec")) -or $any

    $any = (Test-Agent -Name 'ESET Endpoint' `
        -ProcessPattern '^(ekrn|egui|ERAAgent)$' `
        -ServiceNames @('ekrn','ERAAgent') `
        -InstallPaths @(
            "$env:ProgramFiles\ESET",
            "$env:ProgramFiles(x86)\ESET"
        )) -or $any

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

    $any = (Test-Agent -Name 'Bitdefender Endpoint' `
        -ProcessPattern '^(vsserv|vsservppl|EPSecurityService|EPProtectedService|EPUpdateService)$' `
        -ServiceNames @('EPSecurityService','EPProtectedService','EPUpdateService') `
        -InstallPaths @("$env:ProgramFiles\Bitdefender")) -or $any

    $any = (Test-Agent -Name 'Cybereason' `
        -ProcessPattern '^(CybereasonRansomwareProtection|minionhost|ExecutionPreventer|CybereasonActiveProbe)$' `
        -ServiceNames @('CybereasonRansomwareProtection','CybereasonActiveProbe','ExecutionPreventer') `
        -InstallPaths @("$env:ProgramFiles\Cybereason")) -or $any

    $any = (Test-Agent -Name 'Tanium Client' `
        -ProcessPattern '^(TaniumClient|TaniumCX)$' `
        -ServiceNames @('Tanium Client') `
        -InstallPaths @(
            "$env:ProgramFiles\Tanium",
            "$env:ProgramFiles(x86)\Tanium"
        )) -or $any

    $any = (Test-Agent -Name 'Palo Alto Cortex XDR' `
        -ProcessPattern '^(cyserver|cytool|CyveraService|CyveraConsole)$' `
        -ServiceNames @('cyserver','CyveraService') `
        -InstallPaths @(
            "$env:ProgramFiles\Palo Alto Networks",
            "$env:ProgramFiles(x86)\Palo Alto Networks"
        )) -or $any

    $any = (Test-Agent -Name 'Elastic Endpoint Agent' `
        -ProcessPattern '^(elastic-endpoint|elastic-agent)$' `
        -ServiceNames @('ElasticEndpoint','Elastic Agent') `
        -InstallPaths @("$env:ProgramFiles\Elastic")) -or $any

    $any = (Test-Agent -Name 'osquery' `
        -ProcessPattern '^osqueryd$' `
        -ServiceNames @('osqueryd') `
        -InstallPaths @(
            "$env:ProgramFiles\osquery",
            "$env:ProgramData\osquery"
        )) -or $any

    $any = (Test-Agent -Name 'F-Secure / WithSecure' `
        -ProcessPattern '^(fshoster|fsav32|fssm32|fsma32)$' `
        -ServiceNames @('F-Secure Gatekeeper Handler Starter','FSDFWD') `
        -InstallPaths @("$env:ProgramFiles\F-Secure")) -or $any

    if (-not $any) { Write-Info 'No classic agents detected.' }
}

function Find-LogForwarding {
    Write-Section 'LOG FORWARDING'
    $any = $false

    # WEF subscriptions live at HKLM\...\EventForwarding\SubscriptionManager
    # — each REG_SZ value is one collector URI.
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
    if (Test-ServiceRunning -ServiceName 'Wecsvc') {
        Write-Finding -Severity HIGH -Title 'Windows Event Collector service running' -Evidence @(
            'Service: Wecsvc (collector role — this machine RECEIVES events)'
        )
        $any = $true
    }
    if (Test-ServiceRunning -ServiceName 'WinRM') {
        Write-Finding -Severity LOW -Title 'WinRM service running' -Evidence @(
            'Service: WinRM (precondition for WEF push/pull subscriptions and PSRemoting)'
        )
        $any = $true
    }

    $any = (Test-Agent -Name 'Splunk Universal Forwarder' `
        -ProcessPattern '^splunkd$' `
        -ServiceNames @('SplunkForwarder','SplunkUniversalForwarder') `
        -InstallPaths @(
            "$env:ProgramFiles\SplunkUniversalForwarder",
            "$env:ProgramFiles(x86)\SplunkUniversalForwarder"
        )) -or $any

    $any = (Test-Agent -Name 'NXLog' `
        -ProcessPattern '^nxlog$' `
        -ServiceNames @('nxlog') `
        -InstallPaths @(
            "$env:ProgramFiles\nxlog",
            "$env:ProgramFiles(x86)\nxlog"
        )) -or $any

    $any = (Test-Agent -Name 'Elastic Winlogbeat' `
        -ProcessPattern '^winlogbeat$' `
        -ServiceNames @('winlogbeat') `
        -InstallPaths @(
            "$env:ProgramFiles\Elastic\Beats\winlogbeat",
            "$env:ProgramData\Elastic\Beats\winlogbeat"
        )) -or $any

    $any = (Test-Agent -Name 'Elastic Filebeat' `
        -ProcessPattern '^filebeat$' `
        -ServiceNames @('filebeat') `
        -InstallPaths @("$env:ProgramFiles\Elastic\Beats\filebeat")) -or $any

    $any = (Test-Agent -Name 'Elastic Agent' `
        -ProcessPattern '^elastic-agent$' `
        -ServiceNames @('Elastic Agent') `
        -InstallPaths @("$env:ProgramFiles\Elastic\Agent")) -or $any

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

function Find-AuditPolicy {
    Write-Section 'AUDIT POLICY'
    $any = $false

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
        } catch { }
    }

    $cmdlineAudit = Read-RegistryValue -Hive HKLM `
        -SubKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' `
        -ValueName 'ProcessCreationIncludeCmdLine_Enabled'
    if ($cmdlineAudit -eq 1) {
        Write-Finding -Severity HIGH -Title 'Process creation auditing INCLUDES command line (4688)' -Evidence @(
            'Reg:     HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled = 1'
        )
        $any = $true
    }

    # Mirror PS-logging signals from context into findings.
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

    $ppl = Read-RegistryValue -Hive HKLM `
        -SubKey 'SYSTEM\CurrentControlSet\Control\Lsa' -ValueName 'RunAsPPL'
    if ($ppl -eq 1 -or $ppl -eq 2) {
        Write-Finding -Severity MED -Title 'LSA Protection (RunAsPPL) enabled' -Evidence @(
            "Reg:     HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL = $ppl"
            'Effect:  blocks lsass injection / credential theft via standard handles'
        )
        $any = $true
    }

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

function Find-Sysmon {
    Write-Section 'SYSMON / ETW MONITORING'
    $any = $false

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

    # Get-WinEvent -ListLog touches the EventLog service; skip in stealth.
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
        } catch { }
    }

    # ETW autologgers — enumerating subkeys here usually requires admin.
    # If we can't, surface that explicitly rather than silently claiming
    # nothing was found.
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
        } catch { }
    }
    if (-not $autoReadable -and -not (Test-Admin)) {
        Write-Info 'ETW autologger registry not readable — re-run elevated for full visibility.'
    }

    if (-not $any) { Write-Info 'No Sysmon / EDR-class ETW autologger detected.' }
}

function Find-ScheduledTask {
    Write-Section 'SCHEDULED TASKS'
    $any = $false

    # We walk the on-disk XML store directly instead of using
    # Get-ScheduledTask (CIM-backed).
    $tasksRoot = "$env:windir\System32\Tasks"
    if (-not (Test-Path -LiteralPath $tasksRoot -ErrorAction SilentlyContinue)) {
        Write-Info 'Tasks directory not accessible.'
        return
    }

    $suspectRegex = '(curl|wget|Invoke-WebRequest|Invoke-RestMethod|bitsadmin|certutil\s+-urlcache|Net\.WebClient|powershell\s+-enc|powershell\s+-e\s|FromBase64String)'

    try {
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
        } catch { }
        Write-Finding -Severity MED -Title "Outbound connection ($label)" -Evidence @(
            "Peer:    $($c.RemoteAddress):$($c.RemotePort)"
            "Local:   $($c.LocalAddress):$($c.LocalPort)"
            "Process: $procInfo"
        )
        $any = $true
    }

    if (-not $any) { Write-Info 'No outbound connections on SIEM-typical ports.' }
}

function Find-CloudAgent {
    Write-Section 'CLOUD TELEMETRY AGENTS'
    $any = $false

    $any = (Test-Agent -Name 'AWS CloudWatch Agent' `
        -ProcessPattern '^amazon-cloudwatch-agent$' `
        -ServiceNames @('AmazonCloudWatchAgent') `
        -InstallPaths @("$env:ProgramFiles\Amazon\AmazonCloudWatchAgent")) -or $any

    $any = (Test-Agent -Name 'Azure Monitor Agent / MMA' `
        -ProcessPattern '^(MonAgentLauncher|MonAgentCore|MonAgentManager|HealthService|HealthServiceHost)$' `
        -ServiceNames @('AzureMonitorAgent','HealthService') `
        -InstallPaths @(
            "$env:ProgramFiles\Azure Monitor Agent",
            "$env:ProgramFiles\Microsoft Monitoring Agent"
        )) -or $any

    $any = (Test-Agent -Name 'Datadog Agent' `
        -ProcessPattern '^(agent|datadog-agent|trace-agent|process-agent|system-probe)$' `
        -ServiceNames @('datadogagent','datadog-trace-agent','datadog-process-agent') `
        -InstallPaths @("$env:ProgramFiles\Datadog\Datadog Agent")) -or $any

    $any = (Test-Agent -Name 'New Relic Infrastructure' `
        -ProcessPattern '^newrelic-infra$' `
        -ServiceNames @('newrelic-infra') `
        -InstallPaths @("$env:ProgramFiles\New Relic\newrelic-infra")) -or $any

    $any = (Test-Agent -Name 'OpenTelemetry Collector' `
        -ProcessPattern '^(otelcol|otelcol-contrib|splunk-otel-collector)$' `
        -ServiceNames @('splunk-otel-collector','otelcol') `
        -InstallPaths @(
            "$env:ProgramFiles\Splunk\OpenTelemetry Collector",
            "$env:ProgramFiles\OpenTelemetry Collector"
        )) -or $any

    $any = (Test-Agent -Name 'Google Cloud Ops Agent' `
        -ProcessPattern '^(google-cloud-ops-agent-engine|fluent-bit|otelopscol)$' `
        -ServiceNames @('google-cloud-ops-agent','google-cloud-ops-agent-fluent-bit') `
        -InstallPaths @("$env:ProgramFiles\Google\Cloud Operations\Ops Agent")) -or $any

    if (-not $any) { Write-Info 'No cloud telemetry agents detected.' }
}

# =========================================================================
# Main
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

    $modeCount = [int]$Stealth.IsPresent + [int]$Standard.IsPresent + [int]$Full.IsPresent
    if ($modeCount -gt 1) {
        [Console]::Error.WriteLine('[!] -Stealth, -Standard and -Full are mutually exclusive')
        exit 2
    }

    if     ($Stealth) { $script:Mode = 'stealth' }
    elseif ($Full)    { $script:Mode = 'full' }
    else              { $script:Mode = 'standard' }

    if ($script:Mode -eq 'full' -and -not (Test-Admin)) {
        [Console]::Error.WriteLine('[!] -Full requires Administrator; falling back to -Standard')
        $script:Mode = 'standard'
    }

    Write-Banner

    Write-Info "Mode:         $script:Mode"
    Write-Info "Started:      $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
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
