using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Lithnet.Okta.ManagementAgent.Tests
{
    [TestClass]
    public class OktaOAuthScopesTests
    {
        [TestMethod]
        public void MissingReturnedScopeMeansAllRequestedScopesWereGranted()
        {
            IReadOnlyCollection<string> scopes = OktaOAuthScopes.GetGrantedScopes(null);

            CollectionAssert.AreEquivalent(OktaOAuthScopes.Requested.ToList(), scopes.ToList());
        }

        [TestMethod]
        public void ReturnedScopeIsParsedAsFilteredGrantSet()
        {
            IReadOnlyCollection<string> scopes = OktaOAuthScopes.GetGrantedScopes("okta.users.manage okta.schemas.read");

            CollectionAssert.AreEquivalent(
                new string[] { OktaOAuthScopes.UsersManage, OktaOAuthScopes.SchemasRead },
                scopes.ToList());
        }

        [TestMethod]
        public void DuplicateReturnedScopesAreCollapsed()
        {
            IReadOnlyCollection<string> scopes = OktaOAuthScopes.GetGrantedScopes("okta.users.read okta.users.read okta.schemas.read");

            Assert.AreEqual(2, scopes.Count);
        }

        [TestMethod]
        public void EmptyReturnedScopeFailsLoudly()
        {
            InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => OktaOAuthScopes.GetGrantedScopes(" "));

            StringAssert.Contains(exception.Message, "empty scope");
        }

        [TestMethod]
        public void UnexpectedReturnedScopeFailsLoudly()
        {
            InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(() => OktaOAuthScopes.GetGrantedScopes("okta.apps.read"));

            StringAssert.Contains(exception.Message, "okta.apps.read");
        }
    }
}
