using System.Security.Cryptography.X509Certificates;

namespace Lithnet.Okta.ManagementAgent
{
    internal interface ICertificateProvider
    {
        X509Certificate2 GetCertificate(string thumbprint);
    }
}
