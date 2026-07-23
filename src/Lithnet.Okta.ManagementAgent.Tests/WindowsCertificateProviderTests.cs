using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    public class WindowsCertificateProviderTests
    {
        [TestMethod]
        public void NormalizeThumbprintRemovesWhitespaceAndUppercasesHex()
        {
            string normalized = WindowsCertificateProvider.NormalizeThumbprint("00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff 00 11 22 33");

            Assert.AreEqual("00112233445566778899AABBCCDDEEFF00112233", normalized);
        }

        [TestMethod]
        public void NormalizeThumbprintRejectsNonHexadecimalInput()
        {
            Assert.ThrowsExactly<FormatException>(() => WindowsCertificateProvider.NormalizeThumbprint("00112233445566778899AABBCCDDEEFF0011223Z"));
        }

        [TestMethod]
        public void NormalizeThumbprintRejectsWrongLength()
        {
            Assert.ThrowsExactly<FormatException>(() => WindowsCertificateProvider.NormalizeThumbprint("001122"));
        }

        [TestMethod]
        public void FindsCurrentUserCertificateBeforeLocalMachine()
        {
            using (X509Certificate2 certificate = CreateCertificate())
            {
                TestCertificateStore store = new TestCertificateStore();
                store.SetMatches(StoreLocation.CurrentUser, certificate);
                store.SetMatches(StoreLocation.LocalMachine, certificate);
                WindowsCertificateProvider provider = new WindowsCertificateProvider(store);

                using (X509Certificate2 result = provider.GetCertificate(certificate.Thumbprint))
                {
                    Assert.AreEqual(certificate.Thumbprint, result.Thumbprint);
                }

                CollectionAssert.AreEqual(new StoreLocation[] { StoreLocation.CurrentUser }, store.RequestedLocations);
            }
        }

        [TestMethod]
        public void FallsBackToLocalMachineWhenCurrentUserHasNoMatch()
        {
            using (X509Certificate2 certificate = CreateCertificate())
            {
                TestCertificateStore store = new TestCertificateStore();
                store.SetMatches(StoreLocation.LocalMachine, certificate);
                WindowsCertificateProvider provider = new WindowsCertificateProvider(store);

                using (X509Certificate2 result = provider.GetCertificate(certificate.Thumbprint))
                {
                    Assert.AreEqual(certificate.Thumbprint, result.Thumbprint);
                }

                CollectionAssert.AreEqual(new StoreLocation[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine }, store.RequestedLocations);
            }
        }

        [TestMethod]
        public void DuplicateCurrentUserMatchFailsWithoutFallingBack()
        {
            using (X509Certificate2 certificate = CreateCertificate())
            {
                TestCertificateStore store = new TestCertificateStore();
                store.SetMatches(StoreLocation.CurrentUser, certificate, certificate);
                store.SetMatches(StoreLocation.LocalMachine, certificate);
                WindowsCertificateProvider provider = new WindowsCertificateProvider(store);

                InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => provider.GetCertificate(certificate.Thumbprint));

                StringAssert.Contains(exception.Message, "More than one certificate");
                StringAssert.Contains(exception.Message, "CurrentUser\\My");
                CollectionAssert.AreEqual(new StoreLocation[] { StoreLocation.CurrentUser }, store.RequestedLocations);
            }
        }

        [TestMethod]
        public void MissingCertificateNamesBothStores()
        {
            TestCertificateStore store = new TestCertificateStore();
            WindowsCertificateProvider provider = new WindowsCertificateProvider(store);

            InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => provider.GetCertificate("00112233445566778899AABBCCDDEEFF00112233"));

            StringAssert.Contains(exception.Message, "CurrentUser\\My or LocalMachine\\My");
            CollectionAssert.AreEqual(new StoreLocation[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine }, store.RequestedLocations);
        }

        private static X509Certificate2 CreateCertificate()
        {
            using (RSA rsa = RSA.Create(2048))
            {
                CertificateRequest request = new CertificateRequest("CN=certificate store unit test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

                using (X509Certificate2 generatedCertificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1)))
                {
                    byte[] pfx = generatedCertificate.Export(X509ContentType.Pfx);
                    return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.EphemeralKeySet);
                }
            }
        }
    }
}
