using System;
using System.IO;
using System.Security;
using System.Text;
using Okta.Sdk.Client;

namespace Lithnet.Okta.ManagementAgent
{
    internal class JsonWebKeyFileClientAssertionProvider : IClientAssertionProvider
    {
        private const int MaximumPrivateJwkFileSize = 65536;
        private readonly JsonWebKeyClientAssertionProvider assertionProvider;

        public JsonWebKeyFileClientAssertionProvider(string privateJsonWebKeyFilePath)
        {
            string fullPath = ValidateAndNormalizePath(privateJsonWebKeyFilePath);
            string privateJsonWebKey = ReadPrivateJsonWebKey(fullPath);

            try
            {
                this.assertionProvider = new JsonWebKeyClientAssertionProvider(privateJsonWebKey);
            }
            catch (InvalidOperationException ex)
            {
                throw new InvalidOperationException($"The private JWK file '{fullPath}' could not be loaded. {ex.Message}", ex);
            }
        }

        public string CreateClientAssertion(Uri tokenEndpoint, string clientId)
        {
            return this.assertionProvider.CreateClientAssertion(tokenEndpoint, clientId);
        }

        public JsonWebKeyConfiguration GetPublicJsonWebKeyConfiguration()
        {
            return this.assertionProvider.GetPublicJsonWebKeyConfiguration();
        }

        private static string ValidateAndNormalizePath(string privateJsonWebKeyFilePath)
        {
            if (string.IsNullOrWhiteSpace(privateJsonWebKeyFilePath))
            {
                throw new ArgumentException("A private JWK file path is required.", nameof(privateJsonWebKeyFilePath));
            }

            try
            {
                if (!Path.IsPathFullyQualified(privateJsonWebKeyFilePath))
                {
                    throw new InvalidOperationException("The private JWK file path must be a fully qualified path.");
                }

                return Path.GetFullPath(privateJsonWebKeyFilePath);
            }
            catch (Exception ex) when (ex is ArgumentException || ex is NotSupportedException || ex is PathTooLongException)
            {
                throw new InvalidOperationException("The private JWK file path is not valid.", ex);
            }
        }

        private static string ReadPrivateJsonWebKey(string fullPath)
        {
            try
            {
                using (FileStream stream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    if (stream.Length == 0)
                    {
                        throw new InvalidOperationException($"The private JWK file '{fullPath}' is empty.");
                    }

                    if (stream.Length > MaximumPrivateJwkFileSize)
                    {
                        throw new InvalidOperationException($"The private JWK file '{fullPath}' exceeds the maximum supported size of {MaximumPrivateJwkFileSize} bytes.");
                    }

                    byte[] contents = new byte[(int)stream.Length];
                    int totalBytesRead = 0;

                    while (totalBytesRead < contents.Length)
                    {
                        int bytesRead = stream.Read(contents, totalBytesRead, contents.Length - totalBytesRead);
                        if (bytesRead == 0)
                        {
                            throw new EndOfStreamException($"The private JWK file '{fullPath}' ended before all expected bytes could be read.");
                        }

                        totalBytesRead += bytesRead;
                    }

                    int utf8Offset = contents.Length >= 3 &&
                                     contents[0] == 0xEF &&
                                     contents[1] == 0xBB &&
                                     contents[2] == 0xBF
                        ? 3
                        : 0;

                    UTF8Encoding strictUtf8 = new UTF8Encoding(false, true);
                    return strictUtf8.GetString(contents, utf8Offset, contents.Length - utf8Offset);
                }
            }
            catch (FileNotFoundException ex)
            {
                throw new InvalidOperationException($"The private JWK file '{fullPath}' was not found.", ex);
            }
            catch (DirectoryNotFoundException ex)
            {
                throw new InvalidOperationException($"The private JWK file '{fullPath}' was not found.", ex);
            }
            catch (UnauthorizedAccessException ex)
            {
                throw new InvalidOperationException($"The private JWK file '{fullPath}' could not be read. Grant the identity running the management agent read access to the file.", ex);
            }
            catch (SecurityException ex)
            {
                throw new InvalidOperationException($"The private JWK file '{fullPath}' could not be read because access was denied. Grant the identity running the management agent read access to the file.", ex);
            }
            catch (DecoderFallbackException ex)
            {
                throw new InvalidOperationException($"The private JWK file '{fullPath}' is not valid UTF-8 text.", ex);
            }
            catch (IOException ex)
            {
                throw new InvalidOperationException($"The private JWK file '{fullPath}' could not be read.", ex);
            }
        }
    }
}
