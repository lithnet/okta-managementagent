using System;
using Okta.Sdk.Client;

namespace Lithnet.Okta.ManagementAgent
{
    internal interface IClientAssertionProvider
    {
        string CreateClientAssertion(Uri tokenEndpoint, string clientId);

        JsonWebKeyConfiguration GetPublicJsonWebKeyConfiguration();
    }
}
