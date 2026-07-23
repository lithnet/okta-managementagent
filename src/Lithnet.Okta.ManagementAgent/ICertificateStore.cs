using System.Security.Cryptography.X509Certificates;

namespace Lithnet.Okta.ManagementAgent
{
    internal interface ICertificateStore
    {
        X509Certificate2Collection FindByThumbprint(StoreLocation storeLocation, string thumbprint);
    }
}
