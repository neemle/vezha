<#
.SYNOPSIS
  Disposable Postgres for the Vezha backend tests (VEZHA-42).

.DESCRIPTION
  Manages one local container, `vezha-test-db`, published on 127.0.0.1:54330
  only. See rust-backend/TESTING.md.

    start   create the container if needed (or start it), wait until it
            accepts connections, print the VEZHA_TEST_DATABASE_URL line
    stop    docker stop (the container and its data are kept)
    status  state of the container and whether it accepts connections
    url     print the URL only

  Removing the container is deliberately not offered: do it by hand with
  `docker rm vezha-test-db` when you want a clean slate.
#>
param(
    [Parameter(Position = 0)]
    [ValidateSet('start', 'stop', 'status', 'url')]
    [string]$Action = 'status'
)

$ErrorActionPreference = 'Stop'

$Container = 'vezha-test-db'
# neemle/pg.lite:18 = PostgreSQL 18.6 as one static executable (Alpine/musl).
# Pinned by digest so the tag cannot move under the tests.
$Image = 'neemle/pg.lite@sha256:a35ad90536c2666dd382c780ff51fcb3ff5d45be926ea2e1b868dbeb72159193'
$HostAddr = '127.0.0.1'
# 54330 unless that port is taken: set VEZHA_TEST_DB_PORT (the printed URL follows).
$Port = if ($env:VEZHA_TEST_DB_PORT) { [int]$env:VEZHA_TEST_DB_PORT } else { 54330 }
$Url = "postgres://postgres@${HostAddr}:${Port}/postgres"

# Docker Desktop's CLI is not always on PATH for non-interactive shells.
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    $dockerBin = 'C:\Program Files\Docker\Docker\resources\bin'
    if (Test-Path $dockerBin) {
        $env:PATH = "$env:PATH;$dockerBin"
    }
}
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw 'docker CLI not found. Install Docker Desktop or add its bin directory to PATH.'
}

# '' when there is no such container, else created/running/exited/paused/...
function Get-ContainerState {
    $state = docker ps -a --filter "name=^${Container}$" --format '{{.State}}'
    if ($LASTEXITCODE -ne 0) { throw 'docker ps failed (is the Docker daemon running?)' }
    # Always a string: `switch` skips every clause for $null, even `''`, and
    # `[string]` of an empty pipeline result is $null on Windows PowerShell 5.1.
    $first = $state | Select-Object -First 1
    if ($null -eq $first) { return '' }
    return [string]$first
}

function Test-PortOpen {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $connect = $client.BeginConnect($HostAddr, $Port, $null, $null)
        if (-not $connect.AsyncWaitHandle.WaitOne(1000)) { return $false }
        $client.EndConnect($connect)
        return $true
    }
    catch { return $false }
    finally { $client.Close() }
}

# Protocol-level readiness check, no psql needed: send a StartupMessage for
# user postgres and expect AuthenticationOk ('R', length 8, code 0). While the
# server is still initialising or starting up it answers with an error ('E')
# or drops the connection instead.
function Test-PgReady {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $connect = $client.BeginConnect($HostAddr, $Port, $null, $null)
        if (-not $connect.AsyncWaitHandle.WaitOne(1000)) { return $false }
        $client.EndConnect($connect)
        $stream = $client.GetStream()
        $stream.ReadTimeout = 2000

        $ascii = [System.Text.Encoding]::ASCII
        $params = $ascii.GetBytes("user`0postgres`0database`0postgres`0`0")
        $length = 4 + 4 + $params.Length
        $message = [byte[]]@(
            [byte](($length -shr 24) -band 255), [byte](($length -shr 16) -band 255),
            [byte](($length -shr 8) -band 255), [byte]($length -band 255),
            0, 3, 0, 0
        ) + $params
        $stream.Write($message, 0, $message.Length)

        $buffer = New-Object byte[] 9
        $read = 0
        while ($read -lt 9) {
            $n = $stream.Read($buffer, $read, 9 - $read)
            if ($n -le 0) { return $false }
            $read += $n
        }
        # 'R', int32 length = 8, int32 auth code = 0 (AuthenticationOk).
        $ok = ($buffer[0] -eq 0x52) `
            -and (($buffer[1] + $buffer[2] + $buffer[3]) -eq 0) -and ($buffer[4] -eq 8) `
            -and (($buffer[5] + $buffer[6] + $buffer[7] + $buffer[8]) -eq 0)
        if ($ok) {
            $terminate = [byte[]]@(0x58, 0, 0, 0, 4)   # 'X' Terminate
            $stream.Write($terminate, 0, $terminate.Length)
        }
        return $ok
    }
    catch {
        return $false
    }
    finally {
        $client.Close()
    }
}

function Wait-PgReady {
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline) {
        if (Test-PgReady) { return }
        Start-Sleep -Milliseconds 500
    }
    throw "Postgres in container $Container did not become ready within 60 s. See: docker logs $Container"
}

# An existing container keeps the port it was created with, whatever
# VEZHA_TEST_DB_PORT says now: adopt it so the readiness check and the printed
# URL match the container.
function Use-ContainerPort {
    # JSON, not a Go-template string literal: Windows PowerShell 5.1 strips the
    # double quotes of a native command's argument.
    $json = docker inspect -f '{{json .HostConfig.PortBindings}}' $Container
    if ($LASTEXITCODE -ne 0 -or -not $json) { return }
    $bound = ($json | ConvertFrom-Json).'5432/tcp'
    if ($bound) {
        $script:Port = [int]$bound[0].HostPort
        $script:Url = "postgres://postgres@${HostAddr}:${script:Port}/postgres"
    }
}

function Write-UrlLine {
    Write-Host "`$env:VEZHA_TEST_DATABASE_URL = '$Url'"
    Write-Host "(plain: VEZHA_TEST_DATABASE_URL=$Url)"
}

switch ($Action) {
    'start' {
        $state = Get-ContainerState
        if ($state -ne '') { Use-ContainerPort }
        switch ($state) {
            '' {
                # Fail before `docker run`: a failed run leaves a dead container
                # behind that would then have to be removed by hand.
                if (Test-PortOpen) {
                    throw "Port ${HostAddr}:${Port} is already in use by something else. Free it, or set VEZHA_TEST_DB_PORT to another port."
                }
                Write-Host "Creating $Container from $Image ..."
                # `-c max_connections=200` is passed to postgres: the DB tier needs at least 200 since the
                # repositories' pools (VEZHA-238 sized it at 100; VEZHA-35 PG2c-1b measured the peak, see
                # rust-backend/TESTING.md; the harness refuses a server below it). A container made by an
                # older version of this script has 100 and is too small: remove it and run the script again.
                docker run -d --name $Container `
                    -p "${HostAddr}:${Port}:5432" `
                    -e POSTGRES_HOST_AUTH_METHOD=trust `
                    $Image -c max_connections=200 | Out-Null
                if ($LASTEXITCODE -ne 0) { throw 'docker run failed' }
            }
            'running' { Write-Host "$Container is already running." }
            { $_ -in 'exited', 'created' } {
                Write-Host "Starting existing container $Container ..."
                docker start $Container | Out-Null
                if ($LASTEXITCODE -ne 0) { throw 'docker start failed' }
            }
            default { throw "Container $Container is in state '$state'; fix it by hand (docker ps -a)." }
        }
        Wait-PgReady
        Write-Host "$Container is ready on ${HostAddr}:${Port}."
        Write-UrlLine
    }
    'stop' {
        $state = Get-ContainerState
        if ($state -ne 'running') {
            Write-Host "$Container is not running (state: '$state')."
            exit 0
        }
        docker stop $Container | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'docker stop failed' }
        Write-Host "$Container stopped (not removed; remove it by hand with: docker rm $Container)."
    }
    'status' {
        $state = Get-ContainerState
        if ($state -eq '') {
            Write-Host "$Container does not exist. Run: scripts/test-db.ps1 start"
            exit 3
        }
        Use-ContainerPort
        Write-Host "$Container state: $state"
        if ($state -eq 'running') {
            if (Test-PgReady) {
                Write-Host "accepting connections on ${HostAddr}:${Port}"
                Write-UrlLine
                exit 0
            }
            Write-Host "running, but not accepting connections yet on ${HostAddr}:${Port}"
            exit 1
        }
        exit 3
    }
    'url' {
        # Same as start/status: an existing container's own port wins.
        try {
            if ((Get-ContainerState) -ne '') { Use-ContainerPort }
        }
        catch { }
        Write-Output $Url
    }
}
