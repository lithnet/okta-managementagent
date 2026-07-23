using System;
using System.Threading;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    internal class CountingClientAssertionProvider : IClientAssertionProvider
    {
        private int invocationCount;

        public int InvocationCount => this.invocationCount;

        public Uri LastTokenEndpoint { get; private set; }

        public string LastClientId { get; private set; }

        public string CreateClientAssertion(Uri tokenEndpoint, string clientId)
        {
            Interlocked.Increment(ref this.invocationCount);
            this.LastTokenEndpoint = tokenEndpoint;
            this.LastClientId = clientId;
            return "signed-assertion";
        }
    }
}
