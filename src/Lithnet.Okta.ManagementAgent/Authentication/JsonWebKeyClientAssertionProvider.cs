using System;
using System.Linq;
using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;
using Okta.Sdk.Client;

namespace Lithnet.Okta.ManagementAgent
{
    internal class JsonWebKeyClientAssertionProvider : IClientAssertionProvider
    {
        private readonly SecurityKey signingKey;
        private readonly string signingAlgorithm;
        private readonly string keyId;
        private readonly JsonWebKeyConfiguration publicJsonWebKeyConfiguration;

        public JsonWebKeyClientAssertionProvider(string privateJsonWebKey)
        {
            if (string.IsNullOrWhiteSpace(privateJsonWebKey))
            {
                throw new ArgumentException("A private JWK is required.", nameof(privateJsonWebKey));
            }

            JsonWebKey jsonWebKey;

            try
            {
                jsonWebKey = JsonWebKey.Create(privateJsonWebKey);
            }
            catch (Exception ex) when (ex is ArgumentException || ex is System.Text.Json.JsonException)
            {
                throw new InvalidOperationException("The configured private JWK is not valid JWK JSON.");
            }

            this.ValidateCommonParameters(jsonWebKey);
            this.signingKey = this.CreateAndValidateSigningKey(jsonWebKey);
            // Keep private JWK material scoped to this provider instead of IdentityModel's
            // process-wide signature-provider cache.
            this.signingKey.CryptoProviderFactory = new CryptoProviderFactory
            {
                CacheSignatureProviders = false,
            };
            this.signingAlgorithm = jsonWebKey.Alg;
            this.keyId = jsonWebKey.Kid;
            this.signingKey.KeyId = this.keyId;
            this.publicJsonWebKeyConfiguration = CreatePublicJsonWebKeyConfiguration(jsonWebKey);
        }

        public string CreateClientAssertion(Uri tokenEndpoint, string clientId)
        {
            try
            {
                return ClientAssertionBuilder.Create(this.signingKey, this.signingAlgorithm, this.keyId, tokenEndpoint, clientId);
            }
            catch (Exception ex) when (ex is CryptographicException || ex is SecurityTokenException)
            {
                throw new InvalidOperationException($"The private JWK with key ID '{this.keyId}' could not sign the OAuth client assertion.", ex);
            }
        }

        public JsonWebKeyConfiguration GetPublicJsonWebKeyConfiguration()
        {
            return ClonePublicJsonWebKeyConfiguration(this.publicJsonWebKeyConfiguration);
        }

        private static JsonWebKeyConfiguration CreatePublicJsonWebKeyConfiguration(JsonWebKey jsonWebKey)
        {
            return new JsonWebKeyConfiguration
            {
                Kid = jsonWebKey.Kid,
                Kty = jsonWebKey.Kty,
                N = jsonWebKey.N,
                E = jsonWebKey.E,
                Crv = jsonWebKey.Crv,
                X = jsonWebKey.X,
                Y = jsonWebKey.Y,
            };
        }

        private static JsonWebKeyConfiguration ClonePublicJsonWebKeyConfiguration(JsonWebKeyConfiguration source)
        {
            return new JsonWebKeyConfiguration
            {
                Kid = source.Kid,
                Kty = source.Kty,
                N = source.N,
                E = source.E,
                Crv = source.Crv,
                X = source.X,
                Y = source.Y,
            };
        }

        private void ValidateCommonParameters(JsonWebKey jsonWebKey)
        {
            if (string.IsNullOrWhiteSpace(jsonWebKey.Kid))
            {
                throw new InvalidOperationException("The private JWK must contain a non-empty 'kid' value that matches the public JWK registered in Okta.");
            }

            if (string.IsNullOrWhiteSpace(jsonWebKey.Alg))
            {
                throw new InvalidOperationException("The private JWK must contain an 'alg' value.");
            }

            if (!string.IsNullOrWhiteSpace(jsonWebKey.Use) && !string.Equals(jsonWebKey.Use, "sig", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("The private JWK 'use' value must be 'sig' when it is specified.");
            }

            if (jsonWebKey.KeyOps.Count > 0 && !jsonWebKey.KeyOps.Any(operation => string.Equals(operation, "sign", StringComparison.Ordinal)))
            {
                throw new InvalidOperationException("The private JWK 'key_ops' values do not permit signing.");
            }

            if (!jsonWebKey.HasPrivateKey)
            {
                throw new InvalidOperationException("The configured JWK does not contain private key material.");
            }
        }

        private SecurityKey CreateAndValidateSigningKey(JsonWebKey jsonWebKey)
        {
            SecurityKey convertedKey;

            try
            {
                if (!JsonWebKeyConverter.TryConvertToSecurityKey(jsonWebKey, out convertedKey) || convertedKey == null)
                {
                    throw new InvalidOperationException("The configured private JWK could not be converted to a signing key.");
                }
            }
            catch (Exception ex) when (ex is ArgumentException || ex is CryptographicException || ex is NotSupportedException)
            {
                throw new InvalidOperationException("The configured private JWK contains invalid or unsupported key material.");
            }

            if (string.Equals(jsonWebKey.Kty, "RSA", StringComparison.Ordinal))
            {
                return this.ValidateRsaKey(jsonWebKey, convertedKey);
            }

            if (string.Equals(jsonWebKey.Kty, "EC", StringComparison.Ordinal))
            {
                return this.ValidateEcKey(jsonWebKey, convertedKey);
            }

            throw new InvalidOperationException($"The private JWK key type '{jsonWebKey.Kty ?? "(missing)"}' is not supported. Expected 'RSA' or 'EC'.");
        }

        private SecurityKey ValidateRsaKey(JsonWebKey jsonWebKey, SecurityKey convertedKey)
        {
            if (!OktaSigningAlgorithms.IsSupportedRsaAlgorithm(jsonWebKey.Alg))
            {
                throw new InvalidOperationException($"RSA private JWK algorithm '{jsonWebKey.Alg}' is not supported. Expected RS256, RS384, or RS512.");
            }

            RsaSecurityKey rsaSecurityKey = convertedKey as RsaSecurityKey;

            if (rsaSecurityKey == null || rsaSecurityKey.PrivateKeyStatus == PrivateKeyStatus.DoesNotExist)
            {
                throw new InvalidOperationException("The configured RSA JWK could not provide a usable private signing key.");
            }

            if (rsaSecurityKey.KeySize < 2048)
            {
                throw new InvalidOperationException($"The configured RSA JWK has a {rsaSecurityKey.KeySize}-bit key. A key size of at least 2048 bits is required.");
            }

            return rsaSecurityKey;
        }

        private SecurityKey ValidateEcKey(JsonWebKey jsonWebKey, SecurityKey convertedKey)
        {
            if (!OktaSigningAlgorithms.TryGetEcAlgorithm(jsonWebKey.Crv, out string requiredAlgorithm))
            {
                throw new InvalidOperationException($"EC private JWK curve '{jsonWebKey.Crv ?? "(missing)"}' is not supported. Expected P-256, P-384, or P-521.");
            }

            if (!string.Equals(jsonWebKey.Alg, requiredAlgorithm, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"EC private JWK curve '{jsonWebKey.Crv}' must use algorithm '{requiredAlgorithm}', not '{jsonWebKey.Alg}'.");
            }

            ECDsaSecurityKey ecdsaSecurityKey = convertedKey as ECDsaSecurityKey;

            if (ecdsaSecurityKey == null || ecdsaSecurityKey.PrivateKeyStatus == PrivateKeyStatus.DoesNotExist)
            {
                throw new InvalidOperationException("The configured EC JWK could not provide a usable private signing key.");
            }

            return ecdsaSecurityKey;
        }
    }
}
