<#
.SYNOPSIS
    Removes Huntress App Control (WDAC aka App Control for Business) policies left behind after the 
    Huntress agent was uninstalled.

.DESCRIPTION
    Deletes the Huntress policy files from the Code Integrity Active directory and asks Windows to
    reload its policy set so they stop enforcing without a reboot. Only the Huntress policy GUIDs
    are removed. App Control policies from Microsoft, Intune, Group Policy or other vendors are
    never touched.

    Run from an elevated PowerShell prompt, or as SYSTEM from an RMM.

.PARAMETER Force
    Remove the policies even though the Huntress agent or Rio is still installed.

.EXAMPLE
    .\Remove-HuntressAppControlPolicies.ps1

.EXAMPLE
    .\Remove-HuntressAppControlPolicies.ps1 -WhatIf

.NOTES
    Exit codes:
        0     Nothing left to remove, or policies removed and unloaded.
        1     A policy file could not be deleted, or the script was refused.
        3010  Policy files removed, but a reboot is needed to unload them.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

$ExitSuccess = 0
$ExitFailure = 1
$ExitRebootRequired = 3010

# Mirrors huntressAppControlPolicyGUIDs in the agent and ESPM::KnownPolicyIds::HUNTRESS_POLICY_IDS
# in the portal. A new Huntress policy GUID has to be added here as well.
$HuntressPolicies = [ordered]@{
    'a5a7655a-754d-460f-aebe-caccf6e0b07d' = 'Huntress Base'
    'abcbb7bc-71f6-49a7-89ef-55ef07ff7834' = 'Huntress RMM Guard'
    '1501f1fe-e8fe-49c4-91b3-f9907c0b3104' = 'Huntress Block'
    '334daffc-e245-4108-8d5e-91581af36e79' = 'Huntress Block (Testing)'
}

$HuntressServiceNames = @('HuntressAgent', 'HuntressRio')

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-NativeSystem32Path {
    # A 32-bit PowerShell on 64-bit Windows is redirected from System32 to SysWOW64, where neither
    # the policy files nor the refresh tools exist. Sysnative is the unredirected alias.
    $sysnative = Join-Path $env:SystemRoot 'Sysnative'
    if (Test-Path -LiteralPath $sysnative) {
        return $sysnative
    }
    return Join-Path $env:SystemRoot 'System32'
}

function Get-InstalledHuntressServices {
    return @(Get-Service -Name $HuntressServiceNames -ErrorAction SilentlyContinue)
}

function Test-IsSignedByMicrosoft {
    param([string]$Path)

    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    return $signature.Status -eq 'Valid' -and
        $signature.SignerCertificate.Subject -match '(^|,\s*)O=Microsoft Corporation(,|$)'
}

function Invoke-RefreshTool {
    param(
        [string]$Path,
        [string[]]$Arguments = @()
    )

    $output = & $Path @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "$(Split-Path -Leaf $Path) exited with code ${LASTEXITCODE}: $output"
        return $false
    }
    return $true
}

function Update-ActiveAppControlPolicies {
    param([string]$System32)

    # RefreshPolicy.exe is not part of Windows. Huntress installs it into System32, so it is
    # usually still there after an uninstall, and it runs with SYSTEM rights from a writable-by-
    # admins path, hence the signature check before executing it.
    $refreshPolicy = Join-Path $System32 'RefreshPolicy.exe'
    if (Test-Path -LiteralPath $refreshPolicy) {
        if (Test-IsSignedByMicrosoft -Path $refreshPolicy) {
            if (Invoke-RefreshTool -Path $refreshPolicy) {
                return $true
            }
        }
        else {
            Write-Warning "Skipping $refreshPolicy because it is not signed by Microsoft."
        }
    }

    # CiTool ships with Windows 11 22H2 and later only.
    $ciTool = Join-Path $System32 'CiTool.exe'
    if (Test-Path -LiteralPath $ciTool) {
        if (Invoke-RefreshTool -Path $ciTool -Arguments @('--refresh')) {
            return $true
        }
    }

    return $false
}

if (-not (Test-IsAdministrator)) {
    Write-Error 'This script must be run from an elevated PowerShell prompt.' -ErrorAction Continue
    exit $ExitFailure
}

$installedServices = Get-InstalledHuntressServices
if ($installedServices.Count -gt 0 -and -not $Force) {
    $names = ($installedServices | ForEach-Object { $_.Name }) -join ', '
    # Rio reconciles the policies it is assigned, so anything removed here would be redeployed.
    Write-Error ("Huntress is still installed on this host ($names), so it would put these policies back. " +
        'Disable App Control for this host in the Huntress portal, or uninstall the agent first. ' +
        'Use -Force to remove them anyway.') -ErrorAction Continue
    exit $ExitFailure
}

$system32 = Get-NativeSystem32Path
$activePolicyDirectory = Join-Path $system32 'CodeIntegrity\CIPolicies\Active'

$removedCount = 0
$failedCount = 0

foreach ($policyId in $HuntressPolicies.Keys) {
    $policyName = $HuntressPolicies[$policyId]
    $policyFile = Join-Path $activePolicyDirectory "{$policyId}.cip"

    if (-not (Test-Path -LiteralPath $policyFile)) {
        Write-Verbose "$policyName policy is not present ($policyFile)."
        continue
    }

    if (-not $PSCmdlet.ShouldProcess($policyFile, "Remove $policyName policy")) {
        continue
    }

    try {
        Remove-Item -LiteralPath $policyFile -Force
        Write-Output "Removed $policyName policy ($policyFile)."
        $removedCount++
    }
    catch {
        Write-Warning "Unable to remove $policyName policy ($policyFile): $($_.Exception.Message)"
        $failedCount++
    }
}

if ($WhatIfPreference) {
    exit $ExitSuccess
}

if ($failedCount -gt 0) {
    Write-Error "$failedCount Huntress App Control policy file(s) could not be removed." -ErrorAction Continue
    exit $ExitFailure
}

if ($removedCount -eq 0) {
    Write-Output "No Huntress App Control policy files found in $activePolicyDirectory."
}

# Refresh even when no file was found: a policy whose file was already deleted by an earlier
# attempt stays loaded in the kernel until the policy set is reloaded or the host reboots.
if (Update-ActiveAppControlPolicies -System32 $system32) {
    Write-Output 'App Control policies refreshed. No reboot is needed.'
    exit $ExitSuccess
}

if ($removedCount -eq 0) {
    Write-Warning ('Unable to refresh App Control policies. If a Huntress policy is still blocking ' +
        'applications, reboot this host to unload it.')
    exit $ExitRebootRequired
}

Write-Warning ('The policy files were removed, but Windows could not reload its App Control policies. ' +
    'Reboot this host to finish unloading them.')
exit $ExitRebootRequired
