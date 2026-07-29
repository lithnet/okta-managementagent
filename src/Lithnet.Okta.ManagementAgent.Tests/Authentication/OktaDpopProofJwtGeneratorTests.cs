using System;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Okta.Sdk.Client;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    public class OktaDpopProofJwtGeneratorTests
    {
        private const string AccessToken = "test-access-token";

        [TestMethod]
        public void CreatesStandardsCompliantTokenEndpointProof()
        {
            using (OktaDpopProofJwtGenerator generator = CreateGenerator())
            {
                string proof = generator.GenerateJwt();
                JwtSecurityToken jwt = ReadToken(proof);
                JsonElement header = ReadJwtPart(proof, 0);
                JsonElement publicJwk = header.GetProperty("jwk");

                Assert.AreEqual("dpop+jwt", jwt.Header.Typ);
                Assert.AreEqual(SecurityAlgorithms.RsaSha256, jwt.Header.Alg);
                Assert.AreEqual("RSA", publicJwk.GetProperty("kty").GetString());
                Assert.IsTrue(publicJwk.TryGetProperty("n", out JsonElement modulus));
                Assert.IsFalse(string.IsNullOrWhiteSpace(modulus.GetString()));
                Assert.AreEqual("AQAB", publicJwk.GetProperty("e").GetString());
                Assert.IsFalse(publicJwk.TryGetProperty("d", out JsonElement privateExponent));
                Assert.IsFalse(publicJwk.TryGetProperty("p", out JsonElement firstPrime));
                Assert.IsFalse(publicJwk.TryGetProperty("q", out JsonElement secondPrime));
                Assert.AreEqual("POST", jwt.Payload["htm"].ToString());
                Assert.AreEqual("https://example.okta.com/oauth2/v1/token", jwt.Payload["htu"].ToString());
                Assert.IsFalse(string.IsNullOrWhiteSpace(jwt.Payload["jti"].ToString()));
                Assert.IsTrue(jwt.Payload.ContainsKey("iat"));
                Assert.IsFalse(jwt.Payload.ContainsKey("ath"));
                Assert.IsFalse(jwt.Payload.ContainsKey("nonce"));
                ValidateSignature(proof, publicJwk);
            }
        }

        [TestMethod]
        public void CreatesFreshResourceProofWithAccessTokenHashAndNormalizedTarget()
        {
            using (OktaDpopProofJwtGenerator generator = CreateGenerator())
            {
                string firstProof = generator.GenerateJwt("resource-nonce", "get", "https://example.okta.com/api/v1/users?limit=1#fragment", AccessToken);
                string secondProof = generator.GenerateJwt(null, "GET", "https://example.okta.com/api/v1/users?limit=2", AccessToken);
                JwtSecurityToken first = ReadToken(firstProof);
                JwtSecurityToken second = ReadToken(secondProof);
                JsonElement publicJwk = ReadJwtPart(firstProof, 0).GetProperty("jwk");

                Assert.AreEqual("GET", first.Payload["htm"].ToString());
                Assert.AreEqual("https://example.okta.com/api/v1/users", first.Payload["htu"].ToString());
                Assert.AreEqual("resource-nonce", first.Payload["nonce"].ToString());
                Assert.AreEqual(CreateAccessTokenHash(AccessToken), first.Payload["ath"].ToString());
                Assert.AreNotEqual(first.Payload["jti"].ToString(), second.Payload["jti"].ToString());
                Assert.AreNotEqual(firstProof, secondProof);
                Assert.AreEqual(publicJwk.GetProperty("n").GetString(), ReadJwtPart(secondProof, 0).GetProperty("jwk").GetProperty("n").GetString());
                ValidateSignature(firstProof, publicJwk);
                ValidateSignature(secondProof, publicJwk);
            }
        }

        [TestMethod]
        public void RotateKeysPreservesOperationScopedKey()
        {
            using (OktaDpopProofJwtGenerator generator = CreateGenerator())
            {
                string firstProof = generator.GenerateJwt();
                JsonElement firstJwk = ReadJwtPart(firstProof, 0).GetProperty("jwk");

                generator.RotateKeys();
                string secondProof = generator.GenerateJwt();
                JsonElement secondJwk = ReadJwtPart(secondProof, 0).GetProperty("jwk");

                Assert.AreEqual(firstJwk.GetProperty("n").GetString(), secondJwk.GetProperty("n").GetString());
                Assert.AreEqual(firstJwk.GetProperty("e").GetString(), secondJwk.GetProperty("e").GetString());
                Assert.AreNotEqual(ReadToken(firstProof).Payload["jti"].ToString(), ReadToken(secondProof).Payload["jti"].ToString());
                ValidateSignature(secondProof, firstJwk);
            }
        }

        [TestMethod]
        public void ReusesLatestTokenEndpointNonceWithoutApplyingResourceNonce()
        {
            using (OktaDpopProofJwtGenerator generator = CreateGenerator())
            {
                generator.GenerateJwt("token-nonce");
                string cachedNonceProof = generator.GenerateJwt();
                generator.GenerateJwt("resource-nonce", "GET", "https://example.okta.com/api/v1/users", AccessToken);
                string subsequentTokenProof = generator.GenerateJwt();

                Assert.AreEqual("token-nonce", ReadToken(cachedNonceProof).Payload["nonce"].ToString());
                Assert.AreEqual("token-nonce", ReadToken(subsequentTokenProof).Payload["nonce"].ToString());
            }
        }

        [TestMethod]
        public void RejectsInvalidResourceProofInputs()
        {
            using (OktaDpopProofJwtGenerator generator = CreateGenerator())
            {
                InvalidOperationException missingMethod = Assert.ThrowsExactly<InvalidOperationException>(() =>
                    generator.GenerateJwt(uri: "https://example.okta.com/api/v1/users", accessToken: AccessToken));
                InvalidOperationException missingUri = Assert.ThrowsExactly<InvalidOperationException>(() =>
                    generator.GenerateJwt(httpMethod: "GET", accessToken: AccessToken));
                InvalidOperationException relativeUri = Assert.ThrowsExactly<InvalidOperationException>(() =>
                    generator.GenerateJwt(httpMethod: "GET", uri: "/api/v1/users", accessToken: AccessToken));
                InvalidOperationException insecureUri = Assert.ThrowsExactly<InvalidOperationException>(() =>
                    generator.GenerateJwt(httpMethod: "GET", uri: "http://example.okta.com/api/v1/users", accessToken: AccessToken));

                StringAssert.Contains(missingMethod.Message, "HTTP method");
                StringAssert.Contains(missingUri.Message, "absolute request URI");
                StringAssert.Contains(relativeUri.Message, "absolute URI");
                StringAssert.Contains(insecureUri.Message, "HTTPS");
            }
        }

        [TestMethod]
        public void RejectsInvalidTenantDomain()
        {
            Configuration relativeConfiguration = CreateConfiguration();
            relativeConfiguration.OktaDomain = "/tenant";
            Configuration insecureConfiguration = CreateConfiguration();
            insecureConfiguration.OktaDomain = "http://example.okta.com";

            ArgumentException relativeException = Assert.ThrowsExactly<ArgumentException>(() => new OktaDpopProofJwtGenerator(relativeConfiguration));
            ArgumentException insecureException = Assert.ThrowsExactly<ArgumentException>(() => new OktaDpopProofJwtGenerator(insecureConfiguration));

            StringAssert.Contains(relativeException.Message, "absolute URI");
            StringAssert.Contains(insecureException.Message, "HTTPS");
        }

        [TestMethod]
        public void RejectsUseAfterDisposal()
        {
            OktaDpopProofJwtGenerator generator = CreateGenerator();
            generator.Dispose();

            Assert.ThrowsExactly<ObjectDisposedException>(() => generator.GenerateJwt());
            Assert.ThrowsExactly<ObjectDisposedException>(() => generator.RotateKeys());
            generator.Dispose();
        }

        private static OktaDpopProofJwtGenerator CreateGenerator()
        {
            return new OktaDpopProofJwtGenerator(CreateConfiguration());
        }

        private static Configuration CreateConfiguration()
        {
            return new Configuration
            {
                OktaDomain = "https://example.okta.com",
            };
        }

        private static JwtSecurityToken ReadToken(string proof)
        {
            return new JwtSecurityTokenHandler().ReadJwtToken(proof);
        }

        private static JsonElement ReadJwtPart(string jwt, int partIndex)
        {
            string[] parts = jwt.Split('.');
            byte[] json = Base64UrlEncoder.DecodeBytes(parts[partIndex]);

            using (JsonDocument document = JsonDocument.Parse(json))
            {
                return document.RootElement.Clone();
            }
        }

        private static string CreateAccessTokenHash(string accessToken)
        {
            return Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken)));
        }

        private static void ValidateSignature(string proof, JsonElement publicJwk)
        {
            string[] parts = proof.Split('.');
            RSAParameters parameters = new RSAParameters
            {
                Modulus = Base64UrlEncoder.DecodeBytes(publicJwk.GetProperty("n").GetString()),
                Exponent = Base64UrlEncoder.DecodeBytes(publicJwk.GetProperty("e").GetString()),
            };

            using (RSA rsa = RSA.Create())
            {
                rsa.ImportParameters(parameters);
                byte[] signingInput = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
                byte[] signature = Base64UrlEncoder.DecodeBytes(parts[2]);
                Assert.IsTrue(rsa.VerifyData(signingInput, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            }
        }
    }
}
