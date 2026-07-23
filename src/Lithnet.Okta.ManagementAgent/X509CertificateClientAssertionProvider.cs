using System;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.IdentityModel.Tokens;

namespace Lithnet.Okta.ManagementAgent
{
    internal class X509CertificateClientAssertionProvider : IClientAssertionProvider
    {
        private readonly X509Certificate2 certificate;
        private readonly string keyId;
        private readonly string signingAlgorithm;

        public X509CertificateClientAssertionProvider(ICertificateProvider certificateProvider, string certificateThumbprint)
        {
            if (certificateProvider == null)
            {
                throw new ArgumentNullException(nameof(certificateProvider));
            }

            this.certificate = certificateProvider.GetCertificate(certificateThumbprint);

            if (this.certificate == null)
            {
                throw new InvalidOperationException("The certificate provider returned no certificate.");
            }

            this.keyId = WindowsCertificateProvider.NormalizeThumbprint(this.certificate.Thumbprint);
            this.signingAlgorithm = this.ValidateCertificateForSigning();
        }

        public string CreateClientAssertion(Uri tokenEndpoint, string clientId)
        {
            this.EnsureCertificateIsCurrentlyValid();

            try
            {
                if (OktaSigningAlgorithms.IsSupportedEcAlgorithm(this.signingAlgorithm))
                {
                    using (ECDsa privateKey = this.certificate.GetECDsaPrivateKey())
                    {
                        if (privateKey == null)
                        {
                            throw new InvalidOperationException($"The EC private key for certificate '{this.keyId}' is not available.");
                        }

                        ECDsaSecurityKey securityKey = new ECDsaSecurityKey(privateKey)
                        {
                            KeyId = this.keyId,
                        };

                        return ClientAssertionBuilder.Create(securityKey, this.signingAlgorithm, this.keyId, tokenEndpoint, clientId);
                    }
                }

                X509SecurityKey x509SecurityKey = new X509SecurityKey(this.certificate)
                {
                    KeyId = this.keyId,
                };

                return ClientAssertionBuilder.Create(x509SecurityKey, this.signingAlgorithm, this.keyId, tokenEndpoint, clientId);
            }
            catch (Exception ex) when (ex is CryptographicException || ex is SecurityTokenException || ex is NotSupportedException)
            {
                throw new InvalidOperationException($"The private key for certificate '{this.keyId}' could not sign the OAuth client assertion. Ensure the identity running the management agent has read access to the private key.", ex);
            }
        }

        private string ValidateCertificateForSigning()
        {
            this.EnsureCertificateIsCurrentlyValid();

            if (!this.certificate.HasPrivateKey)
            {
                throw new InvalidOperationException($"Certificate '{this.keyId}' does not have an associated private key.");
            }

            X509KeyUsageExtension keyUsage = this.certificate.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();

            if (keyUsage != null && (keyUsage.KeyUsages & X509KeyUsageFlags.DigitalSignature) == 0)
            {
                throw new InvalidOperationException($"Certificate '{this.keyId}' does not permit digital signatures.");
            }

            using (RSA publicKey = this.certificate.GetRSAPublicKey())
            {
                if (publicKey != null)
                {
                    if (publicKey.KeySize < 2048)
                    {
                        throw new InvalidOperationException($"Certificate '{this.keyId}' has a {publicKey.KeySize}-bit RSA key. A key size of at least 2048 bits is required.");
                    }

                    this.EnsureRsaPrivateKeyCanBeOpened();
                    return SecurityAlgorithms.RsaSha256;
                }
            }

            using (ECDsa publicKey = this.certificate.GetECDsaPublicKey())
            {
                if (publicKey != null)
                {
                    ECParameters parameters;

                    try
                    {
                        parameters = publicKey.ExportParameters(false);
                    }
                    catch (CryptographicException ex)
                    {
                        throw new InvalidOperationException($"The public EC key for certificate '{this.keyId}' could not be read.", ex);
                    }

                    if ((!OktaSigningAlgorithms.TryGetJwkCurveName(parameters.Curve.Oid.Value, out string curveName) &&
                         !OktaSigningAlgorithms.TryGetJwkCurveName(parameters.Curve.Oid.FriendlyName, out curveName)) ||
                        !OktaSigningAlgorithms.TryGetEcAlgorithm(curveName, out string signingAlgorithm))
                    {
                        throw new InvalidOperationException($"Certificate '{this.keyId}' uses an EC curve that Okta does not support. Supported curves are P-256, P-384, and P-521.");
                    }

                    this.EnsureEcdsaPrivateKeyCanBeOpened();
                    return signingAlgorithm;
                }
            }

            throw new InvalidOperationException($"Certificate '{this.keyId}' does not contain a supported RSA or EC public key.");
        }

        private void EnsureRsaPrivateKeyCanBeOpened()
        {
            try
            {
                using (RSA privateKey = this.certificate.GetRSAPrivateKey())
                {
                    if (privateKey == null)
                    {
                        throw new InvalidOperationException($"The RSA private key for certificate '{this.keyId}' is not available.");
                    }
                }
            }
            catch (CryptographicException ex)
            {
                throw new InvalidOperationException($"The private key for certificate '{this.keyId}' could not be opened. Ensure the identity running the management agent has read access to the private key.", ex);
            }
        }

        private void EnsureEcdsaPrivateKeyCanBeOpened()
        {
            try
            {
                using (ECDsa privateKey = this.certificate.GetECDsaPrivateKey())
                {
                    if (privateKey == null)
                    {
                        throw new InvalidOperationException($"The EC private key for certificate '{this.keyId}' is not available.");
                    }
                }
            }
            catch (CryptographicException ex)
            {
                throw new InvalidOperationException($"The private key for certificate '{this.keyId}' could not be opened. Ensure the identity running the management agent has read access to the private key.", ex);
            }
        }

        private void EnsureCertificateIsCurrentlyValid()
        {
            DateTime utcNow = DateTime.UtcNow;
            DateTime notBeforeUtc = this.certificate.NotBefore.ToUniversalTime();
            DateTime notAfterUtc = this.certificate.NotAfter.ToUniversalTime();

            if (utcNow < notBeforeUtc)
            {
                throw new InvalidOperationException($"Certificate '{this.keyId}' is not valid until {notBeforeUtc:O}.");
            }

            if (utcNow > notAfterUtc)
            {
                throw new InvalidOperationException($"Certificate '{this.keyId}' expired at {notAfterUtc:O}.");
            }
        }
    }
}
