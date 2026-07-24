[CmdletBinding()]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingConvertToSecureStringWithPlainText', '', Justification = 'Azure Pipelines supplies the protected PFX password through an environment variable, and Import-PfxCertificate requires a SecureString.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Azure Pipelines logging commands must be written to the task host output.')]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-RequiredEnvironmentVariable([string]$name)
{
    $value = [Environment]::GetEnvironmentVariable($name)

    if ([string]::IsNullOrWhiteSpace($value))
    {
        throw "Required environment variable '$name' is empty"
    }

    return $value
}

function ConvertTo-Base64Url([byte[]]$bytes)
{
    return [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

$agentTempDirectory = Get-RequiredEnvironmentVariable 'AGENT_TEMPDIRECTORY'
$buildId = Get-RequiredEnvironmentVariable 'BUILD_BUILDID'
$credentialPath = Join-Path $agentTempDirectory "okta-ma-live-tests-$buildId"
$thumbprintFile = Join-Path $credentialPath 'certificate-thumbprints.txt'

New-Item -Path $credentialPath -ItemType Directory | Out-Null
[System.IO.File]::WriteAllText($thumbprintFile, [string]::Empty)

$jwkFiles = [ordered]@{
    'rsa.jwk.json' = Get-RequiredEnvironmentVariable 'OKTA_TEST_PRIVATE_JWK_RSA'
    'p256.jwk.json' = Get-RequiredEnvironmentVariable 'OKTA_TEST_PRIVATE_JWK_P256'
    'p384.jwk.json' = Get-RequiredEnvironmentVariable 'OKTA_TEST_PRIVATE_JWK_P384'
    'p521.jwk.json' = Get-RequiredEnvironmentVariable 'OKTA_TEST_PRIVATE_JWK_P521'
}

foreach ($entry in $jwkFiles.GetEnumerator())
{
    $path = Join-Path $credentialPath $entry.Key
    [System.IO.File]::WriteAllText($path, $entry.Value, [System.Text.UTF8Encoding]::new($false))
}

$pfxPassword = ConvertTo-SecureString (Get-RequiredEnvironmentVariable 'OKTA_TEST_X509_PFX_PASSWORD') -AsPlainText -Force

function Import-TestCertificate([string]$name, [string]$base64)
{
    if ([string]::IsNullOrWhiteSpace($base64))
    {
        throw "Required PFX value for '$name' is empty"
    }

    try
    {
        $pfxBytes = [Convert]::FromBase64String($base64)
    }
    catch
    {
        throw [FormatException]::new("The '$name' PFX value is not valid base64", $_.Exception)
    }

    $path = Join-Path $credentialPath "$name.pfx"
    [System.IO.File]::WriteAllBytes($path, $pfxBytes)
    $certificates = @(Import-PfxCertificate -FilePath $path -CertStoreLocation Cert:\CurrentUser\My -Password $pfxPassword)
    $privateKeyCertificates = @($certificates | Where-Object { $_.HasPrivateKey })

    if ($privateKeyCertificates.Count -ne 1)
    {
        throw "The '$name' PFX must contain exactly one certificate with a private key; found $($privateKeyCertificates.Count)"
    }

    $certificate = $privateKeyCertificates[0]
    Add-Content -LiteralPath $thumbprintFile -Value $certificate.Thumbprint
    return $certificate.Thumbprint
}

$rsaThumbprint = Import-TestCertificate 'rsa' (Get-RequiredEnvironmentVariable 'OKTA_TEST_X509_RSA_PFX')
$p256Thumbprint = Import-TestCertificate 'p256' (Get-RequiredEnvironmentVariable 'OKTA_TEST_X509_P256_PFX')
$p384Thumbprint = Import-TestCertificate 'p384' (Get-RequiredEnvironmentVariable 'OKTA_TEST_X509_P384_PFX')
$p521Thumbprint = Import-TestCertificate 'p521' (Get-RequiredEnvironmentVariable 'OKTA_TEST_X509_P521_PFX')
$certificateThumbprints = [System.Collections.Generic.List[string]]::new()
$certificateThumbprints.Add($rsaThumbprint)
$certificateThumbprints.Add($p256Thumbprint)
$certificateThumbprints.Add($p384Thumbprint)
$certificateThumbprints.Add($p521Thumbprint)

$getTpmCommand = Get-Command -Name Get-Tpm -ErrorAction SilentlyContinue
$tpmPresent = $null
$tpmReady = $null
$tpmQueryDescription = $null

if ($null -eq $getTpmCommand)
{
    $tpmQueryDescription = 'the Get-Tpm command is unavailable'
}
else
{
    try
    {
        $tpm = Get-Tpm -ErrorAction Stop

        if ($null -ne $tpm -and $null -ne $tpm.PSObject.Properties['TpmPresent'] -and $null -ne $tpm.PSObject.Properties['TpmReady'])
        {
            $tpmPresent = [bool]$tpm.TpmPresent
            $tpmReady = [bool]$tpm.TpmReady
        }
        else
        {
            $tpmQueryDescription = 'Get-Tpm did not return a TPM status object'
        }
    }
    catch
    {
        $tpmQueryDescription = "Get-Tpm failed: $($_.Exception.Message)"
    }
}

if ($tpmPresent -eq $false)
{
    Write-Host '##[section]TPM coverage: the hosted agent reports no TPM, so the TPM-backed X.509 test is not applicable to this run'
}
else
{
    if ($tpmPresent -eq $true -and !$tpmReady)
    {
        throw 'The hosted agent reports that a TPM is present but not ready'
    }

    $subject = "CN=Lithnet Okta MA pipeline TPM test $buildId"
    $certificate = $null

    try
    {
        $certificate = New-SelfSignedCertificate `
            -Type Custom `
            -Subject $subject `
            -KeyAlgorithm RSA `
            -KeyLength 2048 `
            -HashAlgorithm SHA256 `
            -KeyUsage DigitalSignature `
            -KeyExportPolicy NonExportable `
            -Provider 'Microsoft Platform Crypto Provider' `
            -CertStoreLocation 'Cert:\CurrentUser\My' `
            -NotAfter (Get-Date).AddDays(2)
    }
    catch
    {
        if ($tpmPresent -eq $true)
        {
            throw [InvalidOperationException]::new('The hosted agent reports a ready TPM, but a platform-backed test key could not be created', $_.Exception)
        }

        Write-Host "##vso[task.logissue type=warning]TPM coverage is unavailable because $tpmQueryDescription and platform-key creation failed: $($_.Exception.Message)"
    }

    if ($null -ne $certificate)
    {

        Add-Content -LiteralPath $thumbprintFile -Value $certificate.Thumbprint
        $privateKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate)

        try
        {
            if ($null -eq $privateKey)
            {
                throw 'The generated TPM certificate does not expose its private key'
            }

            if ($privateKey -isnot [System.Security.Cryptography.RSACng])
            {
                throw "The generated TPM certificate returned an unexpected private key implementation '$($privateKey.GetType().FullName)'"
            }

            $providerName = $privateKey.Key.Provider.Provider

            if ($providerName -ne 'Microsoft Platform Crypto Provider')
            {
                throw "The generated certificate private key is stored by '$providerName', not the Microsoft Platform Crypto Provider"
            }
        }
        finally
        {
            if ($null -ne $privateKey)
            {
                $privateKey.Dispose()
            }
        }

        $publicKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($certificate)

        try
        {
            if ($null -eq $publicKey)
            {
                throw 'The generated TPM certificate does not expose its RSA public key'
            }

            $parameters = $publicKey.ExportParameters($false)
        }
        finally
        {
            if ($null -ne $publicKey)
            {
                $publicKey.Dispose()
            }
        }

        $kid = $certificate.Thumbprint.ToUpperInvariant()
        [System.IO.File]::WriteAllText((Join-Path $credentialPath 'tpm-jwk-kid.txt'), $kid)
        $publicJwk = @{
            kty = 'RSA'
            kid = $kid
            use = 'sig'
            alg = 'RS256'
            n = ConvertTo-Base64Url $parameters.Modulus
            e = ConvertTo-Base64Url $parameters.Exponent
        } | ConvertTo-Json -Compress

        $orgUrl = (Get-RequiredEnvironmentVariable 'OKTA_TEST_ORG_URL').TrimEnd('/')
        $clientId = Get-RequiredEnvironmentVariable 'OKTA_TEST_OAUTH_CLIENT_ID'
        $apiToken = Get-RequiredEnvironmentVariable 'OKTA_TEST_API_TOKEN'
        $headers = @{
            Authorization = "SSWS $apiToken"
            Accept = 'application/json'
        }
        $registeredKey = Invoke-RestMethod `
            -Uri "$orgUrl/api/v1/apps/$clientId/credentials/jwks" `
            -Method Post `
            -Headers $headers `
            -ContentType 'application/json' `
            -Body $publicJwk

        if ([string]::IsNullOrWhiteSpace($registeredKey.id))
        {
            throw 'Okta accepted the TPM-backed public JWK but did not return its credential ID'
        }

        if ($registeredKey.kid -ne $kid)
        {
            throw "Okta returned kid '$($registeredKey.kid)' after registering TPM key '$kid'"
        }

        [System.IO.File]::WriteAllText((Join-Path $credentialPath 'tpm-jwk-id.txt'), $registeredKey.id)
        $certificateThumbprints.Add($certificate.Thumbprint)
        Write-Host "##[section]TPM coverage: registered and will test non-exportable key $kid"
    }
}

$jwkPaths = @($jwkFiles.Keys | ForEach-Object { Join-Path $credentialPath $_ })
Write-Host "##vso[task.setvariable variable=OKTA_TEST_PRIVATE_JWK_FILE]$($jwkPaths[0])"
Write-Host "##vso[task.setvariable variable=OKTA_TEST_PRIVATE_JWK_FILES]$($jwkPaths -join ';')"
Write-Host "##vso[task.setvariable variable=OKTA_TEST_LIFECYCLE_CERT_THUMBPRINT]$rsaThumbprint"
Write-Host "##vso[task.setvariable variable=OKTA_TEST_CERT_THUMBPRINTS]$($certificateThumbprints -join ';')"
