using System;
using Microsoft.IdentityModel.Tokens;

namespace Lithnet.Okta.ManagementAgent
{
    internal static class OktaSigningAlgorithms
    {
        internal const string P256 = "P-256";
        internal const string P384 = "P-384";
        internal const string P521 = "P-521";

        private const string P256Oid = "1.2.840.10045.3.1.7";
        private const string P384Oid = "1.3.132.0.34";
        private const string P521Oid = "1.3.132.0.35";

        internal static bool IsSupportedRsaAlgorithm(string algorithm)
        {
            return string.Equals(algorithm, SecurityAlgorithms.RsaSha256, StringComparison.Ordinal) ||
                   string.Equals(algorithm, SecurityAlgorithms.RsaSha384, StringComparison.Ordinal) ||
                   string.Equals(algorithm, SecurityAlgorithms.RsaSha512, StringComparison.Ordinal);
        }

        internal static bool IsSupportedEcAlgorithm(string algorithm)
        {
            return string.Equals(algorithm, SecurityAlgorithms.EcdsaSha256, StringComparison.Ordinal) ||
                   string.Equals(algorithm, SecurityAlgorithms.EcdsaSha384, StringComparison.Ordinal) ||
                   string.Equals(algorithm, SecurityAlgorithms.EcdsaSha512, StringComparison.Ordinal);
        }

        internal static bool TryGetEcAlgorithm(string curveName, out string algorithm)
        {
            if (string.Equals(curveName, P256, StringComparison.Ordinal))
            {
                algorithm = SecurityAlgorithms.EcdsaSha256;
                return true;
            }

            if (string.Equals(curveName, P384, StringComparison.Ordinal))
            {
                algorithm = SecurityAlgorithms.EcdsaSha384;
                return true;
            }

            if (string.Equals(curveName, P521, StringComparison.Ordinal))
            {
                algorithm = SecurityAlgorithms.EcdsaSha512;
                return true;
            }

            algorithm = null;
            return false;
        }

        internal static bool TryGetJwkCurveName(string curveIdentifier, out string curveName)
        {
            if (string.Equals(curveIdentifier, P256Oid, StringComparison.Ordinal) ||
                string.Equals(curveIdentifier, "nistP256", StringComparison.OrdinalIgnoreCase))
            {
                curveName = P256;
                return true;
            }

            if (string.Equals(curveIdentifier, P384Oid, StringComparison.Ordinal) ||
                string.Equals(curveIdentifier, "nistP384", StringComparison.OrdinalIgnoreCase))
            {
                curveName = P384;
                return true;
            }

            if (string.Equals(curveIdentifier, P521Oid, StringComparison.Ordinal) ||
                string.Equals(curveIdentifier, "nistP521", StringComparison.OrdinalIgnoreCase))
            {
                curveName = P521;
                return true;
            }

            curveName = null;
            return false;
        }
    }
}
