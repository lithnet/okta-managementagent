using System.Security.Cryptography.X509Certificates;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    internal class TestCertificateProvider : ICertificateProvider
    {
        private readonly X509Certificate2 certificate;

        public TestCertificateProvider(X509Certificate2 certificate)
        {
            this.certificate = certificate;
        }

        public X509Certificate2 GetCertificate(string thumbprint)
        {
            return this.certificate;
        }
    }
}
