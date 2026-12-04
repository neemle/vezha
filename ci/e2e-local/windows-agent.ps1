# The native Windows agent of the local E2E stack, run as a NORMAL USER-SESSION PROCESS:
# never elevated, never `vezha-agent install`, no service, no registry, no firewall, no host
# setting; loopback endpoints and a throw-away directory only.
#
#   powershell -File ci/e2e-local/windows-agent.ps1 -Action start  -StateDir <E2E_STATE_DIR> [-Root <dir>]
#   powershell -File ci/e2e-local/windows-agent.ps1 -Action status -StateDir <E2E_STATE_DIR>
#   powershell -File ci/e2e-local/windows-agent.ps1 -Action stop   -StateDir <E2E_STATE_DIR>
#
# WHY ProgramData IS POINTED AT THE THROW-AWAY DIRECTORY (read this before changing it): on Windows
# the agent keeps its configuration and credentials in %ProgramData%\Vezha when an agent.toml is
# there, and otherwise in the per-user %APPDATA%\Vezha (resolved by the shell API, NOT by the APPDATA
# variable). A machine that already runs a real agent (this one does) would have its credentials
# OVERWRITTEN by a plain `join`. So this script sets ProgramData to a directory of its own that
# already holds a stub agent.toml: the agent then picks that directory for `join` and `run` alike.
# The files of %APPDATA%\Vezha and of the real %ProgramData%\Vezha are never touched; `status`
# prints the modification times of %APPDATA%\Vezha so that this can be checked.
#
# The agent is the build.sh agent-windows binary: no `enigo` feature, so it cannot inject input
# (mouse/keyboard) into this desktop. prevent_sleep and rdp_auto_enable are written as false.
param(
  [Parameter(Mandatory = $true)][ValidateSet('start', 'run', 'status', 'stop')][string]$Action,
  [Parameter(Mandatory = $true)][string]$StateDir,
  [string]$Root = (Join-Path $env:TEMP 'e2e-win-agent'),
  [string]$EnrollEndpoint = 'http://127.0.0.1:15101',
  [string]$IngressEndpoint = 'http://127.0.0.1:15102'
)
$ErrorActionPreference = 'Stop'

$exeSrc = Join-Path $StateDir 'bin\vezha-agent.exe'
$bin = Join-Path $Root 'bin'
$exe = Join-Path $bin 'vezha-agent.exe'
$pd = Join-Path $Root 'ProgramData'
$cfgDir = Join-Path $pd 'Vezha'
$tmp = Join-Path $Root 'tmp'
$pidFile = Join-Path $Root 'agent.pid'
$log = Join-Path $Root 'agent.log'
$errLog = Join-Path $Root 'agent.err.log'

function Show-RealAgentFiles {
  $real = Join-Path $env:APPDATA 'Vezha'
  if (Test-Path $real) {
    Get-ChildItem $real -File | ForEach-Object { '{0}  {1:o}' -f $_.Name, $_.LastWriteTimeUtc } | ForEach-Object { "  %APPDATA%\Vezha\$_" }
  }
}

function Test-NotElevated {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $p = New-Object Security.Principal.WindowsPrincipal($id)
  if ($p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'this PowerShell is elevated: run the test agent from a normal (non-elevated) session'
  }
}

switch ($Action) {
  'start' {
    Test-NotElevated
    if (-not (Test-Path $exeSrc)) { throw "no $exeSrc : build.sh agent-windows first" }
    $otpFile = Join-Path $StateDir 'win-otp'
    $clusterFile = Join-Path $StateDir 'cluster-id'
    if (-not (Test-Path $otpFile)) { throw "no $otpFile : run bootstrap.sh / mint-otp.sh first" }
    $otp = (Get-Content $otpFile -Raw).Trim()
    $cluster = (Get-Content $clusterFile -Raw).Trim()
    New-Item -ItemType Directory -Force $bin, $cfgDir, $tmp | Out-Null
    Copy-Item $exeSrc $exe -Force
    # the stub that makes the agent choose this directory (see the header)
    Set-Content -Path (Join-Path $cfgDir 'agent.toml') -Value "# e2e stub: makes the agent use this directory`nserver_id = `"stub`"`n" -Encoding ascii

    $env:ProgramData = $pd
    $env:TEMP = $tmp
    $env:TMP = $tmp
    $env:VEZHA_OTP = $otp
    Write-Host 'real agent files before:'; Show-RealAgentFiles

    & $exe join --cluster-id $cluster --endpoint $EnrollEndpoint --ingress-endpoint $IngressEndpoint --allow-insecure-transport 2>&1 |
      ForEach-Object { $_ -replace $otp, '***' } | Tee-Object -FilePath (Join-Path $Root 'join.log')
    Remove-Item Env:VEZHA_OTP
    if ($LASTEXITCODE -ne 0) { throw "join failed with exit code $LASTEXITCODE" }

    # no host-visible side effects: the machine may sleep, and the RDP bridge may not flip Remote Desktop on
    $cfg = Join-Path $cfgDir 'agent.toml'
    $text = Get-Content $cfg -Raw
    $text = "prevent_sleep = false`nrdp_auto_enable = false`n" + ($text -replace '(?m)^prevent_sleep\s*=.*\r?\n', '' -replace '(?m)^rdp_auto_enable\s*=.*\r?\n', '')
    Set-Content -Path $cfg -Value $text -Encoding ascii

    $proc = Start-Process -FilePath $exe -ArgumentList @('run', '--config', $cfg) -WorkingDirectory $Root `
      -RedirectStandardOutput $log -RedirectStandardError $errLog -PassThru -WindowStyle Hidden
    $proc.Id | Set-Content $pidFile
    Write-Host "agent started: pid $($proc.Id), log $log, error log $errLog, directory $cfgDir"
    Write-Host 'real agent files after:'; Show-RealAgentFiles
  }
  'run' {
    # start the already enrolled agent again (after a `stop`, or to test an offline / recover cycle): no join, no code
    Test-NotElevated
    $cfg = Join-Path $cfgDir 'agent.toml'
    if (-not (Test-Path (Join-Path $cfgDir 'client.crt'))) { throw "not enrolled yet: use -Action start" }
    $env:ProgramData = $pd
    $env:TEMP = $tmp
    $env:TMP = $tmp
    $proc = Start-Process -FilePath $exe -ArgumentList @('run', '--config', $cfg) -WorkingDirectory $Root `
      -RedirectStandardOutput $log -RedirectStandardError $errLog -PassThru -WindowStyle Hidden
    $proc.Id | Set-Content $pidFile
    Write-Host "agent started again: pid $($proc.Id)"
  }
  'status' {
    if (Test-Path $pidFile) {
      $apid = [int](Get-Content $pidFile)
      $p = Get-Process -Id $apid -ErrorAction SilentlyContinue
      if ($p) { '{0} running, pid {1}, CPU {2:N1}s, WorkingSet {3:N1} MiB, started {4}' -f $p.ProcessName, $p.Id, $p.CPU, ($p.WorkingSet64 / 1MB), $p.StartTime }
      else { "pid $apid is not running" }
    } else { 'no pid file' }
    Show-RealAgentFiles
  }
  'stop' {
    if (Test-Path $pidFile) {
      $apid = [int](Get-Content $pidFile)
      $p = Get-Process -Id $apid -ErrorAction SilentlyContinue
      # only the process this script started, identified by pid AND by its path in $bin
      if ($p -and $p.Path -eq $exe) { Stop-Process -Id $apid; Write-Host "stopped pid $apid" } else { Write-Host "pid $apid is not our agent (or already gone)" }
      Remove-Item $pidFile
    }
    Write-Host "the throw-away directory $Root is left for inspection; delete its files by name (see the README)"
    Show-RealAgentFiles
  }
}
