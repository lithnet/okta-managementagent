using System.Collections.Generic;
using System.Security.Cryptography.X509Certificates;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    internal class TestCertificateStore : ICertificateStore
    {
        private readonly Dictionary<StoreLocation, X509Certificate2Collection> certificates = new Dictionary<StoreLocation, X509Certificate2Collection>();

        public List<StoreLocation> RequestedLocations { get; } = new List<StoreLocation>();

        public X509Certificate2Collection FindByThumbprint(StoreLocation storeLocation, string thumbprint)
        {
            this.RequestedLocations.Add(storeLocation);

            if (this.certificates.TryGetValue(storeLocation, out X509Certificate2Collection matches))
            {
                return matches;
            }

            return new X509Certificate2Collection();
        }

        public void SetMatches(StoreLocation storeLocation, params X509Certificate2[] matches)
        {
            this.certificates[storeLocation] = new X509Certificate2Collection(matches);
        }
    }
}
