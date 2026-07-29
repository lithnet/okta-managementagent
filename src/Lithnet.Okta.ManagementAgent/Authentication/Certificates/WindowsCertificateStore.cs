using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Lithnet.Okta.ManagementAgent
{
    internal class WindowsCertificateStore : ICertificateStore
    {
        public X509Certificate2Collection FindByThumbprint(StoreLocation storeLocation, string thumbprint)
        {
            using (X509Store store = new X509Store(StoreName.My, storeLocation))
            {
                try
                {
                    store.Open(OpenFlags.OpenExistingOnly | OpenFlags.ReadOnly);
                }
                catch (Exception ex) when (ex is CryptographicException || ex is UnauthorizedAccessException)
                {
                    throw new InvalidOperationException($"The {storeLocation}\\My certificate store could not be opened for the identity running the management agent.", ex);
                }

                return store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
            }
        }
    }
}
