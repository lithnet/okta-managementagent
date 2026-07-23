using System;
using System.Linq;
using System.Security.Cryptography.X509Certificates;

namespace Lithnet.Okta.ManagementAgent
{
    internal class WindowsCertificateProvider : ICertificateProvider
    {
        private static readonly StoreLocation[] StoreSearchOrder = new StoreLocation[]
        {
            StoreLocation.CurrentUser,
            StoreLocation.LocalMachine,
        };

        private readonly ICertificateStore certificateStore;

        public WindowsCertificateProvider()
            : this(new WindowsCertificateStore())
        {
        }

        internal WindowsCertificateProvider(ICertificateStore certificateStore)
        {
            this.certificateStore = certificateStore ?? throw new ArgumentNullException(nameof(certificateStore));
        }

        public X509Certificate2 GetCertificate(string thumbprint)
        {
            string normalizedThumbprint = NormalizeThumbprint(thumbprint);

            foreach (StoreLocation storeLocation in StoreSearchOrder)
            {
                X509Certificate2Collection matches = this.certificateStore.FindByThumbprint(storeLocation, normalizedThumbprint);

                if (matches.Count == 0)
                {
                    continue;
                }

                if (matches.Count > 1)
                {
                    throw new InvalidOperationException($"More than one certificate with thumbprint '{normalizedThumbprint}' was found in {storeLocation}\\My.");
                }

                return new X509Certificate2(matches[0]);
            }

            throw new InvalidOperationException($"A certificate with thumbprint '{normalizedThumbprint}' was not found in CurrentUser\\My or LocalMachine\\My for the identity running the management agent.");
        }

        internal static string NormalizeThumbprint(string thumbprint)
        {
            if (string.IsNullOrWhiteSpace(thumbprint))
            {
                throw new ArgumentException("A certificate thumbprint is required.", nameof(thumbprint));
            }

            string normalizedThumbprint = new string(thumbprint.Where(character => !char.IsWhiteSpace(character)).ToArray()).ToUpperInvariant();

            if (normalizedThumbprint.Length != 40 || normalizedThumbprint.Any(character => !Uri.IsHexDigit(character)))
            {
                throw new FormatException("The certificate thumbprint must contain exactly 40 hexadecimal characters.");
            }

            return normalizedThumbprint;
        }
    }
}
