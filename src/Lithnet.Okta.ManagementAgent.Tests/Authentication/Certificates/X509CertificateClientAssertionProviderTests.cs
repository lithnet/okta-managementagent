using System;
using System.IdentityModel.Tokens.Jwt;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.IdentityModel.Tokens;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Okta.Sdk.Client;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    public class X509CertificateClientAssertionProviderTests
    {
        [TestMethod]
        public void CreatesVerifiablePrivateKeyJwtWithRequiredClaims()
        {
            using (X509Certificate2 certificate = CreateRsaCertificate(2048))
            {
                Uri tokenEndpoint = new Uri("https://example.okta.com/oauth2/v1/token");
                X509CertificateClientAssertionProvider provider = new X509CertificateClientAssertionProvider(new TestCertificateProvider(certificate), certificate.Thumbprint);

                string assertion = provider.CreateClientAssertion(tokenEndpoint, "client-id");
                JwtSecurityToken jwt = new JwtSecurityTokenHandler().ReadJwtToken(assertion);

                Assert.AreEqual(SecurityAlgorithms.RsaSha256, jwt.Header.Alg);
                Assert.AreEqual(WindowsCertificateProvider.NormalizeThumbprint(certificate.Thumbprint), jwt.Header.Kid);
                Assert.AreEqual("client-id", jwt.Issuer);
                Assert.AreEqual("client-id", jwt.Subject);
                Assert.AreEqual(tokenEndpoint.AbsoluteUri, jwt.Audiences.Single());
                Assert.IsFalse(string.IsNullOrWhiteSpace(jwt.Id));
                Assert.IsTrue(jwt.ValidTo > DateTime.UtcNow);
                Assert.IsTrue(jwt.ValidTo <= DateTime.UtcNow.AddMinutes(6));

                TokenValidationParameters validationParameters = new TokenValidationParameters
                {
                    ValidIssuer = "client-id",
                    ValidAudience = tokenEndpoint.AbsoluteUri,
                    IssuerSigningKey = new X509SecurityKey(certificate),
                    ValidateIssuer = true,
                    ValidateAudience = true,
                    ValidateIssuerSigningKey = true,
                    ValidateLifetime = true,
                };

                new JwtSecurityTokenHandler().ValidateToken(assertion, validationParameters, out SecurityToken validatedToken);
                Assert.IsNotNull(validatedToken);
            }
        }

        [TestMethod]
        public void CreatesAUniqueJwtIdForEveryAssertion()
        {
            using (X509Certificate2 certificate = CreateRsaCertificate(2048))
            {
                Uri tokenEndpoint = new Uri("https://example.okta.com/oauth2/v1/token");
                X509CertificateClientAssertionProvider provider = new X509CertificateClientAssertionProvider(new TestCertificateProvider(certificate), certificate.Thumbprint);

                JwtSecurityToken first = new JwtSecurityTokenHandler().ReadJwtToken(provider.CreateClientAssertion(tokenEndpoint, "client-id"));
                JwtSecurityToken second = new JwtSecurityTokenHandler().ReadJwtToken(provider.CreateClientAssertion(tokenEndpoint, "client-id"));

                Assert.AreNotEqual(first.Id, second.Id);
            }
        }

        [TestMethod]
        public void CreatesMultipleAssertionsWithSameEcCertificate()
        {
            using (X509Certificate2 certificate = CreateEcCertificate("P-256"))
            {
                Uri tokenEndpoint = new Uri("https://example.okta.com/oauth2/v1/token");
                X509CertificateClientAssertionProvider provider = new X509CertificateClientAssertionProvider(new TestCertificateProvider(certificate), certificate.Thumbprint);

                JwtSecurityToken first = new JwtSecurityTokenHandler().ReadJwtToken(provider.CreateClientAssertion(tokenEndpoint, "client-id"));
                JwtSecurityToken second = new JwtSecurityTokenHandler().ReadJwtToken(provider.CreateClientAssertion(tokenEndpoint, "client-id"));

                Assert.AreNotEqual(first.Id, second.Id);
            }
        }

        [TestMethod]
        public void RejectsCertificateWithoutPrivateKey()
        {
            using (X509Certificate2 certificate = CreateRsaCertificate(2048))
            using (X509Certificate2 publicCertificate = X509CertificateLoader.LoadCertificate(certificate.Export(X509ContentType.Cert)))
            {
                InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => new X509CertificateClientAssertionProvider(new TestCertificateProvider(publicCertificate), publicCertificate.Thumbprint));
                StringAssert.Contains(exception.Message, "does not have an associated private key");
            }
        }

        [TestMethod]
        [DataRow("P-256", SecurityAlgorithms.EcdsaSha256)]
        [DataRow("P-384", SecurityAlgorithms.EcdsaSha384)]
        [DataRow("P-521", SecurityAlgorithms.EcdsaSha512)]
        public void CreatesVerifiableAssertionWithSupportedEcCertificate(string curveName, string expectedAlgorithm)
        {
            using (X509Certificate2 certificate = CreateEcCertificate(curveName))
            using (ECDsa publicKey = certificate.GetECDsaPublicKey())
            {
                Uri tokenEndpoint = new Uri("https://example.okta.com/oauth2/v1/token");
                X509CertificateClientAssertionProvider provider = new X509CertificateClientAssertionProvider(new TestCertificateProvider(certificate), certificate.Thumbprint);

                string assertion = provider.CreateClientAssertion(tokenEndpoint, "client-id");
                JwtSecurityToken jwt = new JwtSecurityTokenHandler().ReadJwtToken(assertion);

                Assert.AreEqual(expectedAlgorithm, jwt.Header.Alg);
                Assert.AreEqual(WindowsCertificateProvider.NormalizeThumbprint(certificate.Thumbprint), jwt.Header.Kid);

                TokenValidationParameters validationParameters = new TokenValidationParameters
                {
                    ValidIssuer = "client-id",
                    ValidAudience = tokenEndpoint.AbsoluteUri,
                    IssuerSigningKey = new ECDsaSecurityKey(publicKey),
                    ValidateIssuer = true,
                    ValidateAudience = true,
                    ValidateIssuerSigningKey = true,
                    ValidateLifetime = true,
                };

                new JwtSecurityTokenHandler().ValidateToken(assertion, validationParameters, out SecurityToken validatedToken);
                Assert.IsNotNull(validatedToken);
            }
        }

        [TestMethod]
        public void RejectsRsaCertificateBelow2048Bits()
        {
            using (X509Certificate2 certificate = CreateRsaCertificate(1024))
            {
                InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => new X509CertificateClientAssertionProvider(new TestCertificateProvider(certificate), certificate.Thumbprint));
                StringAssert.Contains(exception.Message, "at least 2048 bits");
            }
        }

        [TestMethod]
        public void DefaultPolicyAllowsExpiredCertificate()
        {
            using (X509Certificate2 certificate = CreateRsaCertificate(2048, DateTimeOffset.UtcNow.AddHours(-2), DateTimeOffset.UtcNow.AddHours(-1)))
            {
                X509CertificateClientAssertionProvider provider = new X509CertificateClientAssertionProvider(new TestCertificateProvider(certificate), certificate.Thumbprint);

                string assertion = provider.CreateClientAssertion(new Uri("https://example.okta.com/oauth2/v1/token"), "client-id");

                Assert.IsFalse(string.IsNullOrWhiteSpace(assertion));
            }
        }

        [TestMethod]
        public void DefaultPolicyAllowsNotYetValidCertificate()
        {
            using (X509Certificate2 certificate = CreateRsaCertificate(2048, DateTimeOffset.UtcNow.AddHours(1), DateTimeOffset.UtcNow.AddHours(2)))
            {
                X509CertificateClientAssertionProvider provider = new X509CertificateClientAssertionProvider(new TestCertificateProvider(certificate), certificate.Thumbprint);

                string assertion = provider.CreateClientAssertion(new Uri("https://example.okta.com/oauth2/v1/token"), "client-id");

                Assert.IsFalse(string.IsNullOrWhiteSpace(assertion));
            }
        }

        [TestMethod]
        public void EnforcedPolicyAllowsCurrentlyValidCertificate()
        {
            using (X509Certificate2 certificate = CreateRsaCertificate(2048))
            {
                X509CertificateClientAssertionProvider provider = new X509CertificateClientAssertionProvider(new TestCertificateProvider(certificate), certificate.Thumbprint, true);

                string assertion = provider.CreateClientAssertion(new Uri("https://example.okta.com/oauth2/v1/token"), "client-id");

                Assert.IsFalse(string.IsNullOrWhiteSpace(assertion));
            }
        }

        [TestMethod]
        public void EnforcedPolicyRejectsExpiredCertificate()
        {
            using (X509Certificate2 certificate = CreateRsaCertificate(2048, DateTimeOffset.UtcNow.AddHours(-2), DateTimeOffset.UtcNow.AddHours(-1)))
            {
                InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => new X509CertificateClientAssertionProvider(new TestCertificateProvider(certificate), certificate.Thumbprint, true));

                StringAssert.Contains(exception.Message, "expired at");
            }
        }

        [TestMethod]
        public void EnforcedPolicyRejectsNotYetValidCertificate()
        {
            using (X509Certificate2 certificate = CreateRsaCertificate(2048, DateTimeOffset.UtcNow.AddHours(1), DateTimeOffset.UtcNow.AddHours(2)))
            {
                InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => new X509CertificateClientAssertionProvider(new TestCertificateProvider(certificate), certificate.Thumbprint, true));

                StringAssert.Contains(exception.Message, "is not valid until");
            }
        }

        [TestMethod]
        public void ReturnsRsaPublicDescriptorWithoutPrivateMaterial()
        {
            using (X509Certificate2 certificate = CreateRsaCertificate(2048))
            {
                X509CertificateClientAssertionProvider provider = new X509CertificateClientAssertionProvider(new TestCertificateProvider(certificate), certificate.Thumbprint);

                JsonWebKeyConfiguration descriptor = provider.GetPublicJsonWebKeyConfiguration();

                Assert.AreEqual(WindowsCertificateProvider.NormalizeThumbprint(certificate.Thumbprint), descriptor.Kid);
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
        [DataRow("P-256")]
        [DataRow("P-384")]
        [DataRow("P-521")]
        public void ReturnsEcPublicDescriptorWithoutPrivateMaterial(string curveName)
        {
            using (X509Certificate2 certificate = CreateEcCertificate(curveName))
            {
                X509CertificateClientAssertionProvider provider = new X509CertificateClientAssertionProvider(new TestCertificateProvider(certificate), certificate.Thumbprint);

                JsonWebKeyConfiguration descriptor = provider.GetPublicJsonWebKeyConfiguration();

                Assert.AreEqual(WindowsCertificateProvider.NormalizeThumbprint(certificate.Thumbprint), descriptor.Kid);
                Assert.AreEqual("EC", descriptor.Kty);
                Assert.AreEqual(curveName, descriptor.Crv);
                Assert.IsFalse(string.IsNullOrWhiteSpace(descriptor.X));
                Assert.IsFalse(string.IsNullOrWhiteSpace(descriptor.Y));
                Assert.IsNull(descriptor.D);
            }
        }

        private static X509Certificate2 CreateRsaCertificate(int keySize)
        {
            return CreateRsaCertificate(keySize, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        }

        private static X509Certificate2 CreateRsaCertificate(int keySize, DateTimeOffset notBefore, DateTimeOffset notAfter)
        {
            using (RSA rsa = RSA.Create(keySize))
            {
                CertificateRequest request = new CertificateRequest("CN=Okta OAuth unit test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));

                using (X509Certificate2 generatedCertificate = request.CreateSelfSigned(notBefore, notAfter))
                {
                    byte[] pfx = generatedCertificate.Export(X509ContentType.Pfx);
                    return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.EphemeralKeySet);
                }
            }
        }

        private static X509Certificate2 CreateEcCertificate(string curveName)
        {
            ECCurve curve;
            HashAlgorithmName hashAlgorithm;

            if (curveName == "P-256")
            {
                curve = ECCurve.NamedCurves.nistP256;
                hashAlgorithm = HashAlgorithmName.SHA256;
            }
            else if (curveName == "P-384")
            {
                curve = ECCurve.NamedCurves.nistP384;
                hashAlgorithm = HashAlgorithmName.SHA384;
            }
            else if (curveName == "P-521")
            {
                curve = ECCurve.NamedCurves.nistP521;
                hashAlgorithm = HashAlgorithmName.SHA512;
            }
            else
            {
                throw new ArgumentException($"Unsupported test curve '{curveName}'.", nameof(curveName));
            }

            using (ECDsa ecdsa = ECDsa.Create(curve))
            {
                CertificateRequest request = new CertificateRequest("CN=Okta OAuth EC unit test", ecdsa, hashAlgorithm);
                request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));

                using (X509Certificate2 generatedCertificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1)))
                {
                    byte[] pfx = generatedCertificate.Export(X509ContentType.Pfx);
                    return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.EphemeralKeySet);
                }
            }
        }
    }
}
