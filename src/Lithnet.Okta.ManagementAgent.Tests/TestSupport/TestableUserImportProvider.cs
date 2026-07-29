using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.MetadirectoryServices;
using Okta.Sdk.Model;
using System.Threading;
using System.Threading.Tasks;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    internal class TestableUserImportProvider : UserImportProvider
    {
        public TestableUserImportProvider(OktaClientProvider clientProvider, GlobalOptions globalOptions)
            : base(clientProvider, Options.Create(globalOptions), Options.Create(new OktaMAConfigSection()), NullLogger<UserImportProvider>.Instance)
        {
        }

        public Task<AttributeChange> MapAttributeAsync(SchemaAttribute type, User user)
        {
            return base.CreateAttributeChangeAsync(type, ObjectModificationType.Add, user, CancellationToken.None);
        }
    }
}
