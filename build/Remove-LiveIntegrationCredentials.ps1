[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$cleanupErrors = [System.Collections.Generic.List[string]]::new()

function Invoke-CleanupAction([string]$description, [scriptblock]$action)
{
    try
    {
        & $action
    }
    catch
    {
        $cleanupErrors.Add("$description`: $($_.Exception.Message)")
    }
}

$agentTempDirectory = [Environment]::GetEnvironmentVariable('AGENT_TEMPDIRECTORY')
$buildId = [Environment]::GetEnvironmentVariable('BUILD_BUILDID')

if ([string]::IsNullOrWhiteSpace($agentTempDirectory) -or [string]::IsNullOrWhiteSpace($buildId))
{
    throw 'AGENT_TEMPDIRECTORY and BUILD_BUILDID are required to locate the live-test credentials'
}

$credentialPath = Join-Path $agentTempDirectory "okta-ma-live-tests-$buildId"
$resolvedAgentTempDirectory = [System.IO.Path]::GetFullPath($agentTempDirectory).TrimEnd([System.IO.Path]::DirectorySeparatorChar)
$resolvedCredentialPath = [System.IO.Path]::GetFullPath($credentialPath)
$expectedPrefix = $resolvedAgentTempDirectory + [System.IO.Path]::DirectorySeparatorChar

if (!$resolvedCredentialPath.StartsWith($expectedPrefix, [StringComparison]::OrdinalIgnoreCase))
{
    throw "Refusing to clean credential path '$resolvedCredentialPath' because it is outside '$resolvedAgentTempDirectory'"
}

$kidFile = Join-Path $credentialPath 'tpm-jwk-kid.txt'

if (Test-Path -LiteralPath $kidFile)
{
    Invoke-CleanupAction 'Remove the TPM-backed public JWK from Okta' {
        $kid = (Get-Content -LiteralPath $kidFile -Raw).Trim()
        $orgUrl = [Environment]::GetEnvironmentVariable('OKTA_TEST_ORG_URL')
        $clientId = [Environment]::GetEnvironmentVariable('OKTA_TEST_OAUTH_CLIENT_ID')
        $apiToken = [Environment]::GetEnvironmentVariable('OKTA_TEST_API_TOKEN')

        if ([string]::IsNullOrWhiteSpace($kid) -or [string]::IsNullOrWhiteSpace($orgUrl) -or [string]::IsNullOrWhiteSpace($clientId) -or [string]::IsNullOrWhiteSpace($apiToken))
        {
            throw 'The TPM key ID and Okta connection values are required to remove the temporary public JWK'
        }

        $headers = @{
            Authorization = "SSWS $apiToken"
            Accept = 'application/json'
        }
        $keySet = Invoke-RestMethod -Uri "$($orgUrl.TrimEnd('/'))/api/v1/apps/$clientId/credentials/jwks" -Method Get -Headers $headers

        if ($null -eq $keySet.keys)
        {
            throw 'Okta returned an unexpected response when listing client public JWKs'
        }

        $keys = @($keySet.keys)
        $matchingKeys = @($keys | Where-Object { $_.kid -eq $kid })

        if ($matchingKeys.Count -gt 1)
        {
            throw "Okta returned more than one public JWK with temporary kid '$kid'"
        }

        if ($matchingKeys.Count -eq 1)
        {
            $key = $matchingKeys[0]

            if ($key.status -eq 'ACTIVE')
            {
                Invoke-WebRequest `
                    -Uri "$($orgUrl.TrimEnd('/'))/api/v1/apps/$clientId/credentials/jwks/$($key.id)/lifecycle/deactivate" `
                    -Method Post `
                    -Headers $headers `
                    -ContentType 'application/json' | Out-Null
            }

            Invoke-WebRequest `
                -Uri "$($orgUrl.TrimEnd('/'))/api/v1/apps/$clientId/credentials/jwks/$($key.id)" `
                -Method Delete `
                -Headers $headers | Out-Null
            Write-Output "Removed temporary TPM-backed public JWK $kid from Okta"
        }
        else
        {
            Write-Output "Temporary TPM-backed public JWK $kid is already absent from Okta"
        }
    }
}

$thumbprintFile = Join-Path $credentialPath 'certificate-thumbprints.txt'

if (Test-Path -LiteralPath $thumbprintFile)
{
    foreach ($thumbprint in Get-Content -LiteralPath $thumbprintFile)
    {
        if (![string]::IsNullOrWhiteSpace($thumbprint))
        {
            $certificatePath = "Cert:\CurrentUser\My\$($thumbprint.Trim())"
            Invoke-CleanupAction "Remove test certificate $thumbprint and its private key" {
                if (Test-Path -LiteralPath $certificatePath)
                {
                    Remove-Item -LiteralPath $certificatePath -DeleteKey -Force
                }
            }
        }
    }
}

Invoke-CleanupAction "Remove temporary credential directory $resolvedCredentialPath" {
    if (Test-Path -LiteralPath $resolvedCredentialPath)
    {
        Remove-Item -LiteralPath $resolvedCredentialPath -Recurse -Force
    }
}

if ($cleanupErrors.Count -gt 0)
{
    throw "Live integration credential cleanup failed: $($cleanupErrors -join ' | ')"
}
