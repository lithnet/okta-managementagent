using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    internal static class TestJsonWebKeyFactory
    {
        internal static string CreateRsaJwk(RSA rsa, string algorithm, string keyId, bool includePrivateKey)
        {
            return JsonSerializer.Serialize(CreateRsaJwkValues(rsa, algorithm, keyId, includePrivateKey));
        }

        internal static Dictionary<string, object> CreateRsaJwkValues(RSA rsa, string algorithm, string keyId, bool includePrivateKey)
        {
            RSAParameters parameters = rsa.ExportParameters(includePrivateKey);
            Dictionary<string, object> values = new Dictionary<string, object>
            {
                { "kty", "RSA" },
                { "use", "sig" },
                { "alg", algorithm },
                { "kid", keyId },
                { "n", Base64UrlEncoder.Encode(parameters.Modulus) },
                { "e", Base64UrlEncoder.Encode(parameters.Exponent) },
            };

            if (includePrivateKey)
            {
                values.Add("d", Base64UrlEncoder.Encode(parameters.D));
                values.Add("p", Base64UrlEncoder.Encode(parameters.P));
                values.Add("q", Base64UrlEncoder.Encode(parameters.Q));
                values.Add("dp", Base64UrlEncoder.Encode(parameters.DP));
                values.Add("dq", Base64UrlEncoder.Encode(parameters.DQ));
                values.Add("qi", Base64UrlEncoder.Encode(parameters.InverseQ));
            }

            return values;
        }

        internal static string CreateEcJwk(ECDsa ecdsa, string curveName, string algorithm, string keyId, bool includePrivateKey)
        {
            ECParameters parameters = ecdsa.ExportParameters(includePrivateKey);
            Dictionary<string, object> values = new Dictionary<string, object>
            {
                { "kty", "EC" },
                { "use", "sig" },
                { "alg", algorithm },
                { "kid", keyId },
                { "crv", curveName },
                { "x", Base64UrlEncoder.Encode(parameters.Q.X) },
                { "y", Base64UrlEncoder.Encode(parameters.Q.Y) },
            };

            if (includePrivateKey)
            {
                values.Add("d", Base64UrlEncoder.Encode(parameters.D));
            }

            return JsonSerializer.Serialize(values);
        }

        internal static ECCurve GetCurve(string curveName)
        {
            if (curveName == OktaSigningAlgorithms.P256)
            {
                return ECCurve.NamedCurves.nistP256;
            }

            if (curveName == OktaSigningAlgorithms.P384)
            {
                return ECCurve.NamedCurves.nistP384;
            }

            if (curveName == OktaSigningAlgorithms.P521)
            {
                return ECCurve.NamedCurves.nistP521;
            }

            throw new ArgumentException($"Unsupported test curve '{curveName}'.", nameof(curveName));
        }
    }
}
