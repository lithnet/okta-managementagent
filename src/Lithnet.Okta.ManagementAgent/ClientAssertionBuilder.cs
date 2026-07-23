using System;
using System.Collections.Generic;
using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.IdentityModel.Tokens;

namespace Lithnet.Okta.ManagementAgent
{
    internal static class ClientAssertionBuilder
    {
        private static readonly TimeSpan AssertionLifetime = TimeSpan.FromMinutes(5);

        internal static string Create(SecurityKey signingKey, string signingAlgorithm, string keyId, Uri tokenEndpoint, string clientId)
        {
            if (signingKey == null)
            {
                throw new ArgumentNullException(nameof(signingKey));
            }

            if (string.IsNullOrWhiteSpace(signingAlgorithm))
            {
                throw new ArgumentException("A signing algorithm is required.", nameof(signingAlgorithm));
            }

            if (string.IsNullOrWhiteSpace(keyId))
            {
                throw new ArgumentException("A key ID is required.", nameof(keyId));
            }

            if (tokenEndpoint == null)
            {
                throw new ArgumentNullException(nameof(tokenEndpoint));
            }

            if (!tokenEndpoint.IsAbsoluteUri)
            {
                throw new ArgumentException("The OAuth token endpoint must be an absolute URI.", nameof(tokenEndpoint));
            }

            if (string.IsNullOrWhiteSpace(clientId))
            {
                throw new ArgumentException("An OAuth client ID is required.", nameof(clientId));
            }

            signingKey.KeyId = keyId;

            DateTime utcNow = DateTime.UtcNow;
            SigningCredentials signingCredentials = new SigningCredentials(signingKey, signingAlgorithm);
            List<Claim> claims = new List<Claim>
            {
                new Claim(JwtRegisteredClaimNames.Sub, clientId),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("D")),
                new Claim(JwtRegisteredClaimNames.Iat, EpochTime.GetIntDate(utcNow).ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64),
            };

            JwtSecurityToken token = new JwtSecurityToken(
                issuer: clientId,
                audience: tokenEndpoint.AbsoluteUri,
                claims: claims,
                notBefore: null,
                expires: utcNow.Add(AssertionLifetime),
                signingCredentials: signingCredentials);

            return new JwtSecurityTokenHandler().WriteToken(token);
        }
    }
}
