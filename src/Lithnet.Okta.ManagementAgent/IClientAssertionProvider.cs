using System;

namespace Lithnet.Okta.ManagementAgent
{
    internal interface IClientAssertionProvider
    {
        string CreateClientAssertion(Uri tokenEndpoint, string clientId);
    }
}
