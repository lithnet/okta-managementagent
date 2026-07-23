using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Okta.Sdk.Client;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    public class JsonWebKeyClientAssertionProviderTests
    {
        [TestMethod]
        [DataRow(SecurityAlgorithms.RsaSha256)]
        [DataRow(SecurityAlgorithms.RsaSha384)]
        [DataRow(SecurityAlgorithms.RsaSha512)]
        public void CreatesVerifiableAssertionWithSupportedRsaJwk(string algorithm)
        {
            using (RSA rsa = RSA.Create(2048))
            {
                string privateJwk = TestJsonWebKeyFactory.CreateRsaJwk(rsa, algorithm, "rsa-key", true);
                JsonWebKeyClientAssertionProvider provider = new JsonWebKeyClientAssertionProvider(privateJwk);
                Uri tokenEndpoint = new Uri("https://example.okta.com/oauth2/v1/token");

                string assertion = provider.CreateClientAssertion(tokenEndpoint, "client-id");
                JwtSecurityToken jwt = new JwtSecurityTokenHandler().ReadJwtToken(assertion);

                Assert.AreEqual(algorithm, jwt.Header.Alg);
                Assert.AreEqual("rsa-key", jwt.Header.Kid);
                ValidateAssertion(assertion, tokenEndpoint, new RsaSecurityKey(rsa.ExportParameters(false)));
            }
        }

        [TestMethod]
        [DataRow(OktaSigningAlgorithms.P256, SecurityAlgorithms.EcdsaSha256)]
        [DataRow(OktaSigningAlgorithms.P384, SecurityAlgorithms.EcdsaSha384)]
        [DataRow(OktaSigningAlgorithms.P521, SecurityAlgorithms.EcdsaSha512)]
        public void CreatesVerifiableAssertionWithSupportedEcJwk(string curveName, string algorithm)
        {
            using (ECDsa ecdsa = ECDsa.Create(TestJsonWebKeyFactory.GetCurve(curveName)))
            using (ECDsa publicKey = ECDsa.Create(ecdsa.ExportParameters(false)))
            {
                string privateJwk = TestJsonWebKeyFactory.CreateEcJwk(ecdsa, curveName, algorithm, "ec-key", true);
                JsonWebKeyClientAssertionProvider provider = new JsonWebKeyClientAssertionProvider(privateJwk);
                Uri tokenEndpoint = new Uri("https://example.okta.com/oauth2/v1/token");

                string assertion = provider.CreateClientAssertion(tokenEndpoint, "client-id");
                JwtSecurityToken jwt = new JwtSecurityTokenHandler().ReadJwtToken(assertion);

                Assert.AreEqual(algorithm, jwt.Header.Alg);
                Assert.AreEqual("ec-key", jwt.Header.Kid);
                ValidateAssertion(assertion, tokenEndpoint, new ECDsaSecurityKey(publicKey));
            }
        }

        [TestMethod]
        public void RejectsMalformedJsonWithoutEchoingPrivateMaterial()
        {
            const string InvalidPrivateMaterial = "private-secret-value";
            string invalidJwk = "{\"d\":\"" + InvalidPrivateMaterial + "\"";

            InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => new JsonWebKeyClientAssertionProvider(invalidJwk));

            StringAssert.Contains(exception.Message, "not valid JWK JSON");
            Assert.IsFalse(exception.Message.Contains(InvalidPrivateMaterial, StringComparison.Ordinal));
        }

        [TestMethod]
        public void RejectsPublicOnlyRsaJwk()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                string publicJwk = TestJsonWebKeyFactory.CreateRsaJwk(rsa, SecurityAlgorithms.RsaSha256, "rsa-key", false);

                InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => new JsonWebKeyClientAssertionProvider(publicJwk));

                StringAssert.Contains(exception.Message, "does not contain private key material");
            }
        }

        [TestMethod]
        public void RejectsPublicOnlyEcJwk()
        {
            using (ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                string publicJwk = TestJsonWebKeyFactory.CreateEcJwk(ecdsa, OktaSigningAlgorithms.P256, SecurityAlgorithms.EcdsaSha256, "ec-key", false);

                InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => new JsonWebKeyClientAssertionProvider(publicJwk));

                StringAssert.Contains(exception.Message, "does not contain private key material");
            }
        }

        [TestMethod]
        public void RejectsRsaJwkBelow2048Bits()
        {
            using (RSA rsa = RSA.Create(1024))
            {
                string privateJwk = TestJsonWebKeyFactory.CreateRsaJwk(rsa, SecurityAlgorithms.RsaSha256, "rsa-key", true);

                InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => new JsonWebKeyClientAssertionProvider(privateJwk));

                StringAssert.Contains(exception.Message, "at least 2048 bits");
            }
        }

        [TestMethod]
        public void RejectsUnsupportedRsaAlgorithm()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                string privateJwk = TestJsonWebKeyFactory.CreateRsaJwk(rsa, SecurityAlgorithms.RsaSsaPssSha256, "rsa-key", true);

                InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => new JsonWebKeyClientAssertionProvider(privateJwk));

                StringAssert.Contains(exception.Message, "Expected RS256, RS384, or RS512");
            }
        }

        [TestMethod]
        public void RejectsEcAlgorithmThatDoesNotMatchCurve()
        {
            using (ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                string privateJwk = TestJsonWebKeyFactory.CreateEcJwk(ecdsa, OktaSigningAlgorithms.P256, SecurityAlgorithms.EcdsaSha384, "ec-key", true);

                InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => new JsonWebKeyClientAssertionProvider(privateJwk));

                StringAssert.Contains(exception.Message, "must use algorithm 'ES256'");
            }
        }

        [TestMethod]
        public void RejectsMissingKeyId()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                string privateJwk = TestJsonWebKeyFactory.CreateRsaJwk(rsa, SecurityAlgorithms.RsaSha256, null, true);

                InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => new JsonWebKeyClientAssertionProvider(privateJwk));

                StringAssert.Contains(exception.Message, "non-empty 'kid'");
            }
        }

        [TestMethod]
        public void RejectsJwkWhoseUseDoesNotPermitSigning()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                Dictionary<string, object> values = TestJsonWebKeyFactory.CreateRsaJwkValues(rsa, SecurityAlgorithms.RsaSha256, "rsa-key", true);
                values["use"] = "enc";
                string privateJwk = JsonSerializer.Serialize(values);

                InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => new JsonWebKeyClientAssertionProvider(privateJwk));

                StringAssert.Contains(exception.Message, "'use' value must be 'sig'");
            }
        }

        [TestMethod]
        public void RejectsJwkWhoseKeyOperationsDoNotPermitSigning()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                Dictionary<string, object> values = TestJsonWebKeyFactory.CreateRsaJwkValues(rsa, SecurityAlgorithms.RsaSha256, "rsa-key", true);
                values["key_ops"] = new string[] { "verify" };
                string privateJwk = JsonSerializer.Serialize(values);

                InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => new JsonWebKeyClientAssertionProvider(privateJwk));

                StringAssert.Contains(exception.Message, "'key_ops' values do not permit signing");
            }
        }

        [TestMethod]
        public void ReturnsRsaPublicDescriptorWithoutPrivateMaterial()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                string privateJwk = TestJsonWebKeyFactory.CreateRsaJwk(rsa, SecurityAlgorithms.RsaSha256, "rsa-key", true);
                JsonWebKeyClientAssertionProvider provider = new JsonWebKeyClientAssertionProvider(privateJwk);

                JsonWebKeyConfiguration descriptor = provider.GetPublicJsonWebKeyConfiguration();

                Assert.AreEqual("rsa-key", descriptor.Kid);
                Assert.AreEqual("RSA", descriptor.Kty);
                Assert.IsFalse(string.IsNullOrWhiteSpace(descriptor.N));
                Assert.IsFalse(string.IsNullOrWhiteSpace(descriptor.E));
                Assert.IsNull(descriptor.D);
                Assert.IsNull(descriptor.P);
                Assert.IsNull(descriptor.Q);
                Assert.IsNull(descriptor.Dp);
                Assert.IsNull(descriptor.Dq);
                Assert.IsNull(descriptor.Qi);
            }
        }

        [TestMethod]
        public void ReturnsEcPublicDescriptorWithoutPrivateMaterial()
        {
            using (ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                string privateJwk = TestJsonWebKeyFactory.CreateEcJwk(ecdsa, OktaSigningAlgorithms.P256, SecurityAlgorithms.EcdsaSha256, "ec-key", true);
                JsonWebKeyClientAssertionProvider provider = new JsonWebKeyClientAssertionProvider(privateJwk);

                JsonWebKeyConfiguration descriptor = provider.GetPublicJsonWebKeyConfiguration();

                Assert.AreEqual("ec-key", descriptor.Kid);
                Assert.AreEqual("EC", descriptor.Kty);
                Assert.AreEqual(OktaSigningAlgorithms.P256, descriptor.Crv);
                Assert.IsFalse(string.IsNullOrWhiteSpace(descriptor.X));
                Assert.IsFalse(string.IsNullOrWhiteSpace(descriptor.Y));
                Assert.IsNull(descriptor.D);
            }
        }

        private static void ValidateAssertion(string assertion, Uri tokenEndpoint, SecurityKey signingKey)
        {
            TokenValidationParameters validationParameters = new TokenValidationParameters
            {
                ValidIssuer = "client-id",
                ValidAudience = tokenEndpoint.AbsoluteUri,
                IssuerSigningKey = signingKey,
                ValidateIssuer = true,
                ValidateAudience = true,
                ValidateIssuerSigningKey = true,
                ValidateLifetime = true,
            };

            new JwtSecurityTokenHandler().ValidateToken(assertion, validationParameters, out SecurityToken validatedToken);
            Assert.IsNotNull(validatedToken);
        }

    }
}
