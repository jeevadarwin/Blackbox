$binDir = Join-Path $env:USERPROFILE ".blackbox\bin"
if (-not (Test-Path $binDir)) {
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
}

$exeSource = Join-Path $PSScriptRoot "blackbox.exe"
$exeDest = Join-Path $binDir "blackbox.exe"
Copy-Item -Force -Path $exeSource -Destination $exeDest

$userPath = [Environment]::GetEnvironmentVariable("PATH", [EnvironmentVariableTarget]::User)
if (-not $userPath.Contains($binDir)) {
    $newPath = $userPath + ";" + $binDir
    [Environment]::SetEnvironmentVariable("PATH", $newPath, [EnvironmentVariableTarget]::User)
    Write-Host "Added $binDir to User PATH."
} else {
    Write-Host "$binDir is already in User PATH."
}

Write-Host "BlackBox successfully installed! You can now run 'blackbox' from any terminal."
