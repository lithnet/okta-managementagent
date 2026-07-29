using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Okta.Sdk.Client;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    internal class StubAsynchronousClient : IAsynchronousClient
    {
        private readonly ConcurrentQueue<string> dpopProofJwts = new ConcurrentQueue<string>();
        private readonly Func<int, CancellationToken, Task<ApiResponse<OAuthTokenResponse>>> tokenResponseFactory;
        private int postRequestCount;

        public StubAsynchronousClient(Func<int, OAuthTokenResponse> tokenResponseFactory)
        {
            if (tokenResponseFactory == null)
            {
                throw new ArgumentNullException(nameof(tokenResponseFactory));
            }

            this.tokenResponseFactory = (requestNumber, cancellationToken) => Task.FromResult(CreateSuccessResponse(tokenResponseFactory(requestNumber)));
        }

        public StubAsynchronousClient(Func<int, CancellationToken, Task<OAuthTokenResponse>> tokenResponseFactory)
        {
            if (tokenResponseFactory == null)
            {
                throw new ArgumentNullException(nameof(tokenResponseFactory));
            }

            this.tokenResponseFactory = async (requestNumber, cancellationToken) =>
                CreateSuccessResponse(await tokenResponseFactory(requestNumber, cancellationToken).ConfigureAwait(false));
        }

        public StubAsynchronousClient(Func<int, ApiResponse<OAuthTokenResponse>> tokenResponseFactory)
        {
            if (tokenResponseFactory == null)
            {
                throw new ArgumentNullException(nameof(tokenResponseFactory));
            }

            this.tokenResponseFactory = (requestNumber, cancellationToken) => Task.FromResult(tokenResponseFactory(requestNumber));
        }

        public int PostRequestCount => this.postRequestCount;

        public string LastPath { get; private set; }

        public RequestOptions LastRequestOptions { get; private set; }

        public string[] DpopProofJwts => this.dpopProofJwts.ToArray();

        public async Task<ApiResponse<T>> PostAsync<T>(string path, RequestOptions options, IReadableConfiguration configuration = null, CancellationToken cancellationToken = default)
        {
            int requestNumber = Interlocked.Increment(ref this.postRequestCount);
            this.LastPath = path;
            this.LastRequestOptions = options;

            if (options.HeaderParameters.TryGetValue("DPoP", out IList<string> dpopHeaders))
            {
                foreach (string dpopHeader in dpopHeaders)
                {
                    this.dpopProofJwts.Enqueue(dpopHeader);
                }
            }

            if (typeof(T) != typeof(OAuthTokenResponse))
            {
                throw new NotSupportedException($"The stub does not support POST responses of type '{typeof(T).Name}'.");
            }

            ApiResponse<OAuthTokenResponse> response = await this.tokenResponseFactory(requestNumber, cancellationToken).ConfigureAwait(false);
            return (ApiResponse<T>)(object)response;
        }

        public Task<ApiResponse<T>> GetAsync<T>(string path, RequestOptions options, IReadableConfiguration configuration = null, CancellationToken cancellationToken = default)
        {
            throw new NotSupportedException();
        }

        public Task<ApiResponse<T>> PutAsync<T>(string path, RequestOptions options, IReadableConfiguration configuration = null, CancellationToken cancellationToken = default)
        {
            throw new NotSupportedException();
        }

        public Task<ApiResponse<T>> DeleteAsync<T>(string path, RequestOptions options, IReadableConfiguration configuration = null, CancellationToken cancellationToken = default)
        {
            throw new NotSupportedException();
        }

        public Task<ApiResponse<T>> HeadAsync<T>(string path, RequestOptions options, IReadableConfiguration configuration = null, CancellationToken cancellationToken = default)
        {
            throw new NotSupportedException();
        }

        public Task<ApiResponse<T>> OptionsAsync<T>(string path, RequestOptions options, IReadableConfiguration configuration = null, CancellationToken cancellationToken = default)
        {
            throw new NotSupportedException();
        }

        public Task<ApiResponse<T>> PatchAsync<T>(string path, RequestOptions options, IReadableConfiguration configuration = null, CancellationToken cancellationToken = default)
        {
            throw new NotSupportedException();
        }

        private static ApiResponse<OAuthTokenResponse> CreateSuccessResponse(OAuthTokenResponse response)
        {
            return new ApiResponse<OAuthTokenResponse>(HttpStatusCode.OK, null, response);
        }
    }
}
