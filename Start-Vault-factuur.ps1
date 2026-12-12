[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ConsumerUi,
    [Parameter(Mandatory=$true)][string]$Out,
    [string]$Python = "python",
    [switch]$SoftwarePreflight
)
$ErrorActionPreference = 'Stop'
$sourcePath = (Resolve-Path -LiteralPath $ConsumerUi).Path
$outPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)
Push-Location -LiteralPath $PSScriptRoot
try {
    $demoArgs = @('-B','-u','-m','experiments.vault_invoice.run','--consumer-ui',$sourcePath,'--out',$outPath)
    if ($SoftwarePreflight) { $demoArgs += '--software-preflight' }
    & $Python @demoArgs
    $code = $LASTEXITCODE
} finally {
    Pop-Location
}
exit $code
