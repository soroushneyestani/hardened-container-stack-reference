$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
$previousToolchain = $env:GOTOOLCHAIN
$previousProxy = $env:GOPROXY
$previousSumDb = $env:GOSUMDB
$previousGoCache = $env:GOCACHE
$previousGoModCache = $env:GOMODCACHE
try {
    if (-not (Get-Command go -ErrorAction SilentlyContinue) -or
        -not (Get-Command gofmt -ErrorAction SilentlyContinue)) {
        throw 'Go and gofmt must be installed and on PATH.'
    }
    $env:GOTOOLCHAIN = 'local'
    $env:GOPROXY = 'off'
    $env:GOSUMDB = 'off'
    $env:GOCACHE = Join-Path $root 'bin/.go-work/build'
    $env:GOMODCACHE = Join-Path $root 'bin/.go-work/modules'
    $output = Join-Path $root 'bin/verify'
    New-Item -ItemType Directory -Force $output | Out-Null
    $goVersion = go version
    if ($LASTEXITCODE -ne 0 -or $goVersion -notmatch '^go version go1\.27\.4 ') {
        throw "The release verifier requires Go 1.27.4. Found $goVersion"
    }
    Write-Output $goVersion
    $unformatted = @(gofmt -l cmd)
    if ($LASTEXITCODE -ne 0 -or $unformatted.Count) {
        throw ('gofmt check failed: ' + ($unformatted -join ', '))
    }
    go mod verify
    if ($LASTEXITCODE -ne 0) { throw 'Go module verification failed.' }
    go vet ./...
    if ($LASTEXITCODE -ne 0) { throw 'go vet failed.' }

    $report = Join-Path $output 'go-test.jsonl'
    $stream = [IO.StreamWriter]::new($report, $false, [Text.UTF8Encoding]::new($false))
    try {
        go test -count=1 -json ./... | ForEach-Object { $stream.WriteLine($_) }
        if ($LASTEXITCODE -ne 0) { throw "Go tests failed. See $report" }
    } finally { $stream.Dispose() }
    $passed = 0
    Get-Content -Encoding UTF8 $report | ForEach-Object {
        $event = ConvertFrom-Json -InputObject $_
        if ($event.Action -eq 'pass' -and $event.Test) { $passed++ }
    }
    if ($passed -eq 0) { throw 'The test report contains no passing tests.' }
    Write-Output "$passed Go test cases passed. Report: $report"

    $name = if ($env:OS -eq 'Windows_NT') { 'stack.exe' } else { 'stack' }
    go build -trimpath -buildvcs=false '-ldflags=-s -w -buildid=' -o (Join-Path $output $name) ./cmd/stack
    if ($LASTEXITCODE -ne 0) { throw 'Native build failed.' }
} finally {
    $env:GOTOOLCHAIN = $previousToolchain
    $env:GOPROXY = $previousProxy
    $env:GOSUMDB = $previousSumDb
    $env:GOCACHE = $previousGoCache
    $env:GOMODCACHE = $previousGoModCache
    Pop-Location
}
