param([switch]$Check, [string]$Resume = '')
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$pythonCommand = Get-Command py -ErrorAction SilentlyContinue
if (-not $pythonCommand) { $pythonCommand = Get-Command python -ErrorAction SilentlyContinue }
if (-not $pythonCommand) { throw 'Install Python 3.10+ from python.org and reopen PowerShell.' }
$venvPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $venvPython)) {
    & $pythonCommand.Source -m venv (Join-Path $PSScriptRoot '.venv')
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the Python virtual environment.' }
}
& $venvPython -m pip install -r (Join-Path $PSScriptRoot 'requirements.txt')
if ($LASTEXITCODE -ne 0) { throw 'Could not install Python dependencies.' }
$taskArguments = @((Join-Path $PSScriptRoot 'cascade.py'))
if ($Check) { $taskArguments += '--check' } else { $taskArguments += '--experimental-install' }
if ($Resume) { $taskArguments += @('--resume', $Resume) }
& $venvPython @taskArguments
exit $LASTEXITCODE
