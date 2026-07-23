using System;
using System.Linq;
using System.Net.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Okta.Sdk;
using Okta.Sdk.Configuration;
using Okta.Sdk.Internal;

namespace Lithnet.Okta.ManagementAgent
{
    internal class OktaClientProvider
    {
        private readonly ILogger<OktaClientProvider> logger;
        private readonly ConnectivityOptions connectivityOptions;
        private readonly OktaMAConfigSection maConfig;
        private OktaClient client;

        public OktaClientProvider(ILogger<OktaClientProvider> clientProvider, IOptions<ConnectivityOptions> connectivityOptions, IOptions<OktaMAConfigSection> maConfig)
        {
            this.logger = clientProvider;
            this.connectivityOptions = connectivityOptions.Value;
            this.maConfig = maConfig.Value;
        }

        public OktaClient GetClient()
        {
            if (this.client == null)
            {
                ProxyConfiguration proxyConfig = null;

                if (!string.IsNullOrWhiteSpace(this.maConfig.ProxyUrl))
                {
                    proxyConfig = new ProxyConfiguration() { Host = this.maConfig.ProxyUrl };
                    this.logger.LogInformation($"Using proxy host {proxyConfig.Host}");
                }

                this.logger.LogInformation($"Setting up connection to {this.connectivityOptions.TenantUrl}");

                NLog.Extensions.Logging.NLogLoggerProvider f = new NLog.Extensions.Logging.NLogLoggerProvider();
                ILogger nlogger = f.CreateLogger("ext-logger");

                OktaClientConfiguration oktaConfig = new OktaClientConfiguration
                {
                    OktaDomain = this.connectivityOptions.TenantUrl,
                    Proxy = proxyConfig,
                    ConnectionTimeout = this.connectivityOptions.HttpClientTimeout,
                    MaxRetries = 8,
                };

                IOAuthTokenProvider oAuthTokenProvider = null;

                if (this.connectivityOptions.AuthenticationMethod == OktaAuthenticationMethods.ApiToken)
                {
                    if (string.IsNullOrWhiteSpace(this.connectivityOptions.ApiKey))
                    {
                        throw new InvalidOperationException("An API key is required when API token authentication is selected.");
                    }

                    oktaConfig.AuthorizationMode = AuthorizationMode.SSWS;
                    oktaConfig.Token = this.connectivityOptions.ApiKey;
                    this.logger.LogInformation("Using Okta API token authentication");
                }
                else if (this.connectivityOptions.AuthenticationMethod == OktaAuthenticationMethods.OAuthPrivateJsonWebKey ||
                         this.connectivityOptions.AuthenticationMethod == OktaAuthenticationMethods.OAuthX509Certificate)
                {
                    Uri tokenEndpoint = CreateTokenEndpoint(this.connectivityOptions.TenantUrl);
                    IClientAssertionProvider assertionProvider;

                    if (this.connectivityOptions.AuthenticationMethod == OktaAuthenticationMethods.OAuthPrivateJsonWebKey)
                    {
                        assertionProvider = new JsonWebKeyFileClientAssertionProvider(this.connectivityOptions.PrivateJsonWebKeyFile);
                        this.logger.LogInformation("Using OAuth private_key_jwt authentication with a private JWK file");
                    }
                    else
                    {
                        ICertificateProvider certificateProvider = new WindowsCertificateProvider();
                        assertionProvider = new X509CertificateClientAssertionProvider(certificateProvider, this.connectivityOptions.CertificateThumbprint);
                        this.logger.LogInformation("Using OAuth private_key_jwt authentication with an X.509 certificate from CurrentUser\\My or LocalMachine\\My");
                    }

                    HttpClient tokenHttpClient = this.CreateHttpClient(nlogger, oktaConfig);

                    oktaConfig.AuthorizationMode = AuthorizationMode.BearerToken;
                    oktaConfig.ClientId = this.connectivityOptions.OAuthClientId;
                    oktaConfig.Scopes = OktaOAuthScopes.ManagementAgent.ToList();
                    oAuthTokenProvider = new OktaOAuthTokenProvider(tokenEndpoint, this.connectivityOptions.OAuthClientId, OktaOAuthScopes.ManagementAgent, assertionProvider, tokenHttpClient, nlogger);
                }
                else
                {
                    throw new InvalidOperationException($"The authentication method '{this.connectivityOptions.AuthenticationMethod}' is not supported.");
                }

                HttpClient httpClient = this.CreateHttpClient(nlogger, oktaConfig);
                this.client = new OktaClient(oktaConfig, httpClient, nlogger, new DefaultRetryStrategy(oktaConfig.MaxRetries ?? 8, 0, 1), oAuthTokenProvider: oAuthTokenProvider);
            }

            return this.client;
        }

        private HttpClient CreateHttpClient(ILogger nlogger, OktaClientConfiguration oktaConfig)
        {
            if (this.maConfig.HttpDebugEnabled)
            {
                this.logger.LogWarning("WARNING: HTTPS Debugging enabled. Service certificate validation is disabled");
                return this.CreateDebugHttpClient(nlogger, oktaConfig);
            }

            return DefaultHttpClient.Create(oktaConfig.ConnectionTimeout, oktaConfig.Proxy, nlogger);
        }

        private static Uri CreateTokenEndpoint(string tenantUrl)
        {
            if (!Uri.TryCreate(tenantUrl, UriKind.Absolute, out Uri tenantUri))
            {
                throw new InvalidOperationException("The configured tenant URL is not a valid absolute URI.");
            }

            if (!string.IsNullOrEmpty(tenantUri.Query) || !string.IsNullOrEmpty(tenantUri.Fragment) || tenantUri.AbsolutePath != "/")
            {
                throw new InvalidOperationException("The tenant URL must be the Okta organization root URL and must not contain a path, query string, or fragment.");
            }

            UriBuilder tokenEndpoint = new UriBuilder(tenantUri.Scheme, tenantUri.Host, tenantUri.IsDefaultPort ? -1 : tenantUri.Port, "/oauth2/v1/token");
            return tokenEndpoint.Uri;
        }

        private HttpClient CreateDebugHttpClient(ILogger nlogger, OktaClientConfiguration oktaConfig)
        {
            HttpClientHandler handler = new HttpClientHandler
            {
                AllowAutoRedirect = false,
                ServerCertificateCustomValidationCallback = (httpRequestMessage, x509Certificate2, x509Chain, sslPolicyErrors) => true,
            };

            if (oktaConfig.Proxy != null)
            {
                handler.Proxy = new DefaultProxy(oktaConfig.Proxy, nlogger);
            }

            HttpClient httpClient = new HttpClient(handler, true)
            {
                Timeout = TimeSpan.FromSeconds(oktaConfig.ConnectionTimeout ?? OktaClientConfiguration.DefaultConnectionTimeout),
            };

            this.logger.LogTrace($"Using timeout of {httpClient.Timeout.TotalSeconds} second(s) from configuration");

            //// Workaround for https://github.com/dotnet/corefx/issues/11224
            //httpClient.DefaultRequestHeaders.Add("Connection", "close");
            return httpClient;
        }
    }
}
