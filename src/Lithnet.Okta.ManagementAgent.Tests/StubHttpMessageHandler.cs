using System;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    internal class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<int, HttpResponseMessage> responseFactory;
        private int requestCount;

        public StubHttpMessageHandler(Func<int, HttpResponseMessage> responseFactory)
        {
            this.responseFactory = responseFactory;
        }

        public int RequestCount => this.requestCount;

        public Uri LastRequestUri { get; private set; }

        public string LastRequestBody { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            int currentRequestCount = Interlocked.Increment(ref this.requestCount);
            this.LastRequestUri = request.RequestUri;
            this.LastRequestBody = request.Content == null ? null : await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            return this.responseFactory(currentRequestCount);
        }
    }
}
