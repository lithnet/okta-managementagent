using System;
using System.Net;
using System.Net.Http;
using Microsoft.Extensions.Logging;

namespace Lithnet.Okta.ManagementAgent
{
    internal static class OktaHttpMessageHandlerFactory
    {
        public static HttpClientHandler Create(OktaMAConfigSection configuration, ILogger logger)
        {
            if (configuration == null)
            {
                throw new ArgumentNullException(nameof(configuration));
            }

            if (logger == null)
            {
                throw new ArgumentNullException(nameof(logger));
            }

            if (configuration.ConnectionLimit <= 0)
            {
                throw new InvalidOperationException("The HTTP connection limit must be greater than zero.");
            }

            HttpClientHandler handler = new HttpClientHandler
            {
                AllowAutoRedirect = true,
                AutomaticDecompression = DecompressionMethods.All,
                MaxConnectionsPerServer = configuration.ConnectionLimit,
                UseCookies = false,
            };

            logger.LogInformation(
                "Using a shared HTTP connection pool with a maximum of {ConnectionLimit} connections per server",
                configuration.ConnectionLimit);

            if (configuration.HttpDebugEnabled)
            {
                logger.LogWarning("WARNING: HTTPS debugging enabled. Service certificate validation is disabled");
                handler.AllowAutoRedirect = false;
                handler.ServerCertificateCustomValidationCallback = (httpRequestMessage, certificate, chain, policyErrors) => true;
            }

            return handler;
        }
    }
}
