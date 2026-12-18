# Development setup on Windows 11: venv in .\venv, editable install, tests.
# The permission and deploy tests need POSIX groups and are skipped on Windows;
# the tool itself only runs on the Linux gateways.
param([switch]$NoTest)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$py = if ($env:PYTHON) { $env:PYTHON } else { "py" }
if (-not (Test-Path venv)) { & $py -3 -m venv venv }
& .\venv\Scripts\python.exe -m pip install -q --upgrade pip
& .\venv\Scripts\python.exe -m pip install -q -e ".[dev]"
if (-not $NoTest) { & .\venv\Scripts\python.exe -m pytest -q }
