using System;
using Okta.Sdk.Client;

namespace Lithnet.Okta.ManagementAgent
{
    internal class OktaClientAssertionJwtGenerator : IClientAssertionJwtGenerator
    {
        private readonly IClientAssertionProvider assertionProvider;
        private readonly Uri tokenEndpoint;
        private readonly string clientId;

        public OktaClientAssertionJwtGenerator(IClientAssertionProvider assertionProvider, Uri tokenEndpoint, string clientId)
        {
            this.assertionProvider = assertionProvider ?? throw new ArgumentNullException(nameof(assertionProvider));
            this.tokenEndpoint = tokenEndpoint ?? throw new ArgumentNullException(nameof(tokenEndpoint));

            if (!this.tokenEndpoint.IsAbsoluteUri || !string.Equals(this.tokenEndpoint.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException("The OAuth token endpoint must be an absolute HTTPS URI.", nameof(tokenEndpoint));
            }

            if (string.IsNullOrWhiteSpace(clientId))
            {
                throw new ArgumentException("An OAuth client ID is required.", nameof(clientId));
            }

            this.clientId = clientId;
        }

        public string GenerateJwt()
        {
            return this.assertionProvider.CreateClientAssertion(this.tokenEndpoint, this.clientId);
        }
    }
}
