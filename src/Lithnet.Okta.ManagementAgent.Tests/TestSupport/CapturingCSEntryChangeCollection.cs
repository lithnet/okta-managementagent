using Lithnet.Ecma2Framework;
using Microsoft.MetadirectoryServices;
using System.Collections.Concurrent;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    internal sealed class CapturingCSEntryChangeCollection : ICSEntryChangeCollection
    {
        public ConcurrentQueue<CSEntryChange> Entries { get; } = new ConcurrentQueue<CSEntryChange>();

        public void AddCSEntryChange(CSEntryChange csentry)
        {
            this.Entries.Enqueue(csentry);
        }
    }
}
