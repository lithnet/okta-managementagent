using System;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    internal class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<int, HttpRequestMessage, HttpResponseMessage> responseFactory;
        private int requestCount;

        public StubHttpMessageHandler(Func<int, HttpRequestMessage, HttpResponseMessage> responseFactory)
        {
            this.responseFactory = responseFactory ?? throw new ArgumentNullException(nameof(responseFactory));
        }

        public int RequestCount => this.requestCount;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int currentRequestCount = Interlocked.Increment(ref this.requestCount);
            return Task.FromResult(this.responseFactory(currentRequestCount, request));
        }
    }
}
