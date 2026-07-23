using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using Okta.Sdk.Client;

namespace Lithnet.Okta.ManagementAgent
{
    internal sealed class OktaDpopProofJwtGenerator : IDpopProofJwtGenerator, IDisposable
    {
        private const int KeySize = 2048;
        private readonly object signingLock = new object();
        private readonly Uri tokenEndpoint;
        private readonly RSA signingKey;
        private readonly RsaSecurityKey signingSecurityKey;
        private bool disposed;
        private string tokenEndpointNonce;

        public OktaDpopProofJwtGenerator(IReadableConfiguration configuration)
        {
            if (configuration == null)
            {
                throw new ArgumentNullException(nameof(configuration));
            }

            this.tokenEndpoint = CreateTokenEndpoint(configuration.OktaDomain);
            this.signingKey = RSA.Create(KeySize);
            this.signingSecurityKey = new RsaSecurityKey(this.signingKey)
            {
                // The DPoP key belongs to this worker operation. Do not let IdentityModel's
                // signature-provider cache retain it after the generator is disposed.
                CryptoProviderFactory = new CryptoProviderFactory
                {
                    CacheSignatureProviders = false,
                },
            };
        }

        public void RotateKeys()
        {
            lock (this.signingLock)
            {
                this.ThrowIfDisposed();

                // Okta SDK 10 calls RotateKeys before every token request. A DPoP access token is bound
                // to the key used at the token endpoint, so rotating here can invalidate concurrent
                // requests that still hold the previous token. The ECMA worker defines the key lifetime:
                // one key is created for the worker session and disposed when that session ends.
            }
        }

        public string GenerateJwt(string nonce = null, string httpMethod = null, string uri = null, string accessToken = null)
        {
            lock (this.signingLock)
            {
                this.ThrowIfDisposed();

                Uri targetUri = this.GetTargetUri(uri);
                bool tokenEndpointProof = string.IsNullOrEmpty(accessToken) && IsSameEndpoint(targetUri, this.tokenEndpoint);
                string effectiveNonce = nonce;

                if (tokenEndpointProof)
                {
                    if (!string.IsNullOrWhiteSpace(nonce))
                    {
                        this.tokenEndpointNonce = nonce;
                    }
                    else
                    {
                        effectiveNonce = this.tokenEndpointNonce;
                    }
                }

                string method = httpMethod;

                if (string.IsNullOrWhiteSpace(method))
                {
                    if (!tokenEndpointProof)
                    {
                        throw new InvalidOperationException("An HTTP method is required when generating a DPoP proof for an API request.");
                    }

                    method = "POST";
                }

                if (!string.IsNullOrEmpty(accessToken) && string.IsNullOrWhiteSpace(uri))
                {
                    throw new InvalidOperationException("An absolute request URI is required when generating a DPoP proof for an access token.");
                }

                try
                {
                    return this.CreateProof(method, targetUri, effectiveNonce, accessToken);
                }
                catch (Exception ex) when (ex is CryptographicException || ex is SecurityTokenException)
                {
                    throw new InvalidOperationException("The operation-scoped DPoP key could not sign a proof JWT.", ex);
                }
            }
        }

        public void Dispose()
        {
            lock (this.signingLock)
            {
                if (this.disposed)
                {
                    return;
                }

                this.disposed = true;
                this.tokenEndpointNonce = null;
                this.signingKey.Dispose();
            }
        }

        private string CreateProof(string httpMethod, Uri targetUri, string nonce, string accessToken)
        {
            JwtPayload payload = new JwtPayload
            {
                { "htm", httpMethod.ToUpperInvariant() },
                { "htu", targetUri.GetLeftPart(UriPartial.Path) },
                { "iat", DateTimeOffset.UtcNow.ToUnixTimeSeconds() },
                { "jti", Guid.NewGuid().ToString("D") },
            };

            if (!string.IsNullOrWhiteSpace(nonce))
            {
                payload.Add("nonce", nonce);
            }

            if (!string.IsNullOrEmpty(accessToken))
            {
                payload.Add("ath", CreateAccessTokenHash(accessToken));
            }

            RSAParameters publicParameters = this.signingKey.ExportParameters(false);
            Dictionary<string, object> publicJsonWebKey = new Dictionary<string, object>
            {
                { "kty", "RSA" },
                { "e", Base64UrlEncoder.Encode(publicParameters.Exponent) },
                { "n", Base64UrlEncoder.Encode(publicParameters.Modulus) },
            };
            Dictionary<string, string> outboundAlgorithmMap = new Dictionary<string, string>
            {
                { "alg", SecurityAlgorithms.RsaSha256 },
            };
            Dictionary<string, object> additionalHeaders = new Dictionary<string, object>
            {
                { "jwk", publicJsonWebKey },
            };
            SigningCredentials signingCredentials = new SigningCredentials(this.signingSecurityKey, SecurityAlgorithms.RsaSha256);
            JwtHeader header = new JwtHeader(signingCredentials, outboundAlgorithmMap, "dpop+jwt", additionalHeaders);
            JwtSecurityToken token = new JwtSecurityToken(header, payload);
            return new JwtSecurityTokenHandler().WriteToken(token);
        }

        private Uri GetTargetUri(string uri)
        {
            if (string.IsNullOrWhiteSpace(uri))
            {
                return this.tokenEndpoint;
            }

            if (!Uri.TryCreate(uri, UriKind.Absolute, out Uri targetUri))
            {
                throw new InvalidOperationException("The DPoP proof target URI must be an absolute URI.");
            }

            if (!string.Equals(targetUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("The DPoP proof target URI must use HTTPS.");
            }

            return targetUri;
        }

        private static Uri CreateTokenEndpoint(string oktaDomain)
        {
            if (!Uri.TryCreate(oktaDomain, UriKind.Absolute, out Uri tenantUri))
            {
                throw new ArgumentException("The Okta domain must be an absolute URI.", nameof(oktaDomain));
            }

            if (!string.Equals(tenantUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException("The Okta domain must use HTTPS.", nameof(oktaDomain));
            }

            return new Uri(tenantUri, "/oauth2/v1/token");
        }

        private static bool IsSameEndpoint(Uri first, Uri second)
        {
            return string.Equals(first.GetLeftPart(UriPartial.Path), second.GetLeftPart(UriPartial.Path), StringComparison.OrdinalIgnoreCase);
        }

        private static string CreateAccessTokenHash(string accessToken)
        {
            byte[] accessTokenBytes = Encoding.ASCII.GetBytes(accessToken);
            byte[] hash = SHA256.HashData(accessTokenBytes);
            return Base64UrlEncoder.Encode(hash);
        }

        private void ThrowIfDisposed()
        {
            if (this.disposed)
            {
                throw new ObjectDisposedException(nameof(OktaDpopProofJwtGenerator));
            }
        }
    }
}
