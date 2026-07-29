using System;
using System.IdentityModel.Tokens.Jwt;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    public class JsonWebKeyFileClientAssertionProviderTests
    {
        [TestMethod]
        public void LoadsPrivateJwkAndCreatesAssertion()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                string privateJwk = TestJsonWebKeyFactory.CreateRsaJwk(rsa, SecurityAlgorithms.RsaSha256, "rsa-file-key", true);
                string path = WriteTemporaryFile(privateJwk);

                try
                {
                    JsonWebKeyFileClientAssertionProvider provider = new JsonWebKeyFileClientAssertionProvider(path);
                    string assertion = provider.CreateClientAssertion(new Uri("https://example.okta.com/oauth2/v1/token"), "client-id");
                    JwtSecurityToken jwt = new JwtSecurityTokenHandler().ReadJwtToken(assertion);

                    Assert.AreEqual(SecurityAlgorithms.RsaSha256, jwt.Header.Alg);
                    Assert.AreEqual("rsa-file-key", jwt.Header.Kid);
                }
                finally
                {
                    File.Delete(path);
                }
            }
        }

        [TestMethod]
        public void RejectsRelativePath()
        {
            InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(
                () => new JsonWebKeyFileClientAssertionProvider("private-jwk.json"));

            StringAssert.Contains(exception.Message, "fully qualified");
        }

        [TestMethod]
        public void RejectsMissingFile()
        {
            string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".json");

            InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(
                () => new JsonWebKeyFileClientAssertionProvider(path));

            StringAssert.Contains(exception.Message, "was not found");
            StringAssert.Contains(exception.Message, path);
        }

        [TestMethod]
        public void RejectsEmptyFile()
        {
            string path = WriteTemporaryFile(string.Empty);

            try
            {
                InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(
                    () => new JsonWebKeyFileClientAssertionProvider(path));

                StringAssert.Contains(exception.Message, "is empty");
            }
            finally
            {
                File.Delete(path);
            }
        }

        [TestMethod]
        public void RejectsFileLargerThanMaximumSupportedSize()
        {
            string path = WriteTemporaryFile(new string('x', 65537));

            try
            {
                InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(
                    () => new JsonWebKeyFileClientAssertionProvider(path));

                StringAssert.Contains(exception.Message, "65536 bytes");
            }
            finally
            {
                File.Delete(path);
            }
        }

        [TestMethod]
        public void RejectsInvalidUtf8()
        {
            string path = CreateTemporaryPath();
            File.WriteAllBytes(path, new byte[] { 0xC3, 0x28 });

            try
            {
                InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(
                    () => new JsonWebKeyFileClientAssertionProvider(path));

                StringAssert.Contains(exception.Message, "not valid UTF-8");
            }
            finally
            {
                File.Delete(path);
            }
        }

        [TestMethod]
        public void AcceptsUtf8ByteOrderMark()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                string privateJwk = TestJsonWebKeyFactory.CreateRsaJwk(rsa, SecurityAlgorithms.RsaSha256, "rsa-file-key", true);
                byte[] preamble = Encoding.UTF8.GetPreamble();
                byte[] jwkBytes = Encoding.UTF8.GetBytes(privateJwk);
                byte[] fileBytes = new byte[preamble.Length + jwkBytes.Length];
                Buffer.BlockCopy(preamble, 0, fileBytes, 0, preamble.Length);
                Buffer.BlockCopy(jwkBytes, 0, fileBytes, preamble.Length, jwkBytes.Length);

                string path = CreateTemporaryPath();
                File.WriteAllBytes(path, fileBytes);

                try
                {
                    JsonWebKeyFileClientAssertionProvider provider = new JsonWebKeyFileClientAssertionProvider(path);
                    string assertion = provider.CreateClientAssertion(new Uri("https://example.okta.com/oauth2/v1/token"), "client-id");
                    JwtSecurityToken jwt = new JwtSecurityTokenHandler().ReadJwtToken(assertion);

                    Assert.AreEqual(SecurityAlgorithms.RsaSha256, jwt.Header.Alg);
                    Assert.AreEqual("rsa-file-key", jwt.Header.Kid);
                }
                finally
                {
                    File.Delete(path);
                }
            }
        }

        [TestMethod]
        public void RejectsUtf16Text()
        {
            string path = CreateTemporaryPath();
            File.WriteAllBytes(path, Encoding.Unicode.GetBytes("\uFEFF{\"kty\":\"RSA\"}"));

            try
            {
                InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(
                    () => new JsonWebKeyFileClientAssertionProvider(path));

                StringAssert.Contains(exception.Message, "not valid UTF-8");
            }
            finally
            {
                File.Delete(path);
            }
        }

        [TestMethod]
        public void MalformedJwkErrorNamesFileWithoutEchoingPrivateMaterial()
        {
            const string PrivateMaterial = "private-secret-value";
            string path = WriteTemporaryFile("{\"d\":\"" + PrivateMaterial + "\"");

            try
            {
                InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(
                    () => new JsonWebKeyFileClientAssertionProvider(path));

                StringAssert.Contains(exception.Message, path);
                StringAssert.Contains(exception.Message, "not valid JWK JSON");
                Assert.IsFalse(exception.Message.Contains(PrivateMaterial, StringComparison.Ordinal));
            }
            finally
            {
                File.Delete(path);
            }
        }

        private static string WriteTemporaryFile(string contents)
        {
            string path = CreateTemporaryPath();
            File.WriteAllText(path, contents);
            return path;
        }

        private static string CreateTemporaryPath()
        {
            return Path.Combine(Path.GetTempPath(), "Lithnet.Okta.ManagementAgent.Tests-" + Guid.NewGuid().ToString("N") + ".json");
        }
    }
}
