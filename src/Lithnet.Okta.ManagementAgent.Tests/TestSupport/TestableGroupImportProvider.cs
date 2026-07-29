using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.MetadirectoryServices;
using Okta.Sdk.Model;
using System.Threading;
using System.Threading.Tasks;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    internal class TestableGroupImportProvider : GroupImportProvider
    {
        public TestableGroupImportProvider(OktaClientProvider clientProvider, GlobalOptions globalOptions)
            : base(clientProvider, Options.Create(globalOptions), Options.Create(new OktaMAConfigSection()), NullLogger<GroupImportProvider>.Instance)
        {
        }

        public Task<AttributeChange> MapAttributeAsync(SchemaAttribute type, Group group)
        {
            return base.CreateAttributeChangeAsync(type, ObjectModificationType.Add, group, CancellationToken.None);
        }
    }
}
