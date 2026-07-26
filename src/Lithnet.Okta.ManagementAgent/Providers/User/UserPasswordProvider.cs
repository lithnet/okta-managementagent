using System;
using System.Runtime.InteropServices;
using System.Security;
using System.Threading;
using System.Threading.Tasks;
using Lithnet.Ecma2Framework;
using Microsoft.MetadirectoryServices;
using Okta.Sdk.Api;
using Okta.Sdk.Model;

namespace Lithnet.Okta.ManagementAgent
{
    internal class UserPasswordProvider : IObjectPasswordProvider
    {
        private readonly IUserApi userApi;
        private readonly IUserCredApi userCredApi;
        private PasswordContext context;

        public UserPasswordProvider(OktaClientProvider clientProvider)
        {
            this.userApi = clientProvider.GetUserApi();
            this.userCredApi = clientProvider.GetUserCredApi();
        }

        public Task InitializeAsync(PasswordContext context)
        {
            this.context = context;
            return Task.CompletedTask;
        }

        public Task<bool> CanPerformPasswordOperationAsync(CSEntry csentry)
        {
            return Task.FromResult(csentry.ObjectType == "user");
        }

        public async Task SetPasswordAsync(CSEntry csentry, SecureString newPassword, PasswordOptions options)
        {
            UpdateUserRequest request = new UpdateUserRequest
            {
                Credentials = new UserCredentials()
                {
                    Password = new PasswordCredential()
                    {
                        Value = ConvertToUnsecureString(newPassword)
                    }
                }
            };

            string dn = csentry.DN == null ? null : csentry.DN.ToString();
            await this.userApi.UpdateUserAsync(dn, request, cancellationToken: CancellationToken.None);
        }

        public async Task ChangePasswordAsync(CSEntry csentry, SecureString oldPassword, SecureString newPassword)
        {
            string dn = csentry.DN == null ? null : csentry.DN.ToString();
            await this.userCredApi.ChangePasswordAsync(dn,
                new ChangePasswordRequest
                {
                    NewPassword = new PasswordCredential { Value = ConvertToUnsecureString(newPassword) },
                    OldPassword = new PasswordCredential { Value = ConvertToUnsecureString(oldPassword) },
                });
        }

        private static string ConvertToUnsecureString(SecureString securePassword)
        {
            if (securePassword == null)
            {
                throw new ArgumentNullException(nameof(securePassword));
            }

            IntPtr unmanagedString = IntPtr.Zero;

            try
            {
                unmanagedString = Marshal.SecureStringToGlobalAllocUnicode(securePassword);
                return Marshal.PtrToStringUni(unmanagedString);
            }
            finally
            {
                Marshal.ZeroFreeGlobalAllocUnicode(unmanagedString);
            }
        }
    }
}
