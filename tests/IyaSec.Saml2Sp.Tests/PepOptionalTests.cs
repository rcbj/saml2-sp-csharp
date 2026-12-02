// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Text.RegularExpressions;
using IyaSec.Saml;

namespace IyaSec.Saml2Sp.Tests;

/// <summary>
/// The embedded PEP is optional and pinned, as the Rust crate's `pep` feature:
/// a plain build has none and refuses a pep section, -p:IyaPep=true builds it
/// in from the commit iya-pep.commit names, and a release builds it the way
/// the images do.
/// </summary>
public class PepOptionalTests
{
#if IYA_PEP
    /// <summary>The PEP run of the suite really has the PEP, so its tests are not quietly compiled out.</summary>
    [Fact]
    public void ThePepRunIsBuiltWithThePep()
    {
        Assert.True(ConfigFile.PepBuilt);
    }
#else
    [Fact]
    public void APepSectionIsRefusedWithoutThePep()
    {
        Assert.False(ConfigFile.PepBuilt);
        var config = World.TestConfig(new Dictionary<string, object?>
        {
            ["pep"] = new Dictionary<string, object?> { ["name"] = "pep-demo", ["assertionKey"] = "/k.pem" },
        });
        var refused = Assert.Throws<SamlException>(() => ServiceProvider.Create(config, "", null));
        Assert.Equal("config", refused.Code);
        Assert.Equal(ConfigFile.PepNotBuilt, refused.Message);
        Assert.Contains("-p:IyaPep=true", refused.Message);
        var nulled = World.TestConfig(new Dictionary<string, object?> { ["pep"] = null });
        Assert.Null(ServiceProvider.Create(nulled, "", null).Config.Pep);
        Assert.Null(ServiceProvider.Create(World.TestConfig(), "", null).Config.Pep);
    }
#endif

    [Fact]
    public void ThePinIsACommitAndEveryBuildPacksFromIt()
    {
        var root = Root();
        var pin = File.ReadAllText(Path.Combine(root, "iya-pep.commit")).Trim();
        Assert.Matches(new Regex("^[0-9a-f]{40}$"), pin);
        var dockerfile = File.ReadAllText(Path.Combine(root, "Dockerfile"));
        var publish = File.ReadAllText(Path.Combine(root, ".github", "workflows", "publish.yml"));
        Assert.Contains("pack_iya_pep.sh /pep/iya-pep.commit /nupkg", dockerfile);
        Assert.Contains("-p:IyaPep=true", dockerfile);
        Assert.Contains("pack_iya_pep.sh iya-pep.commit /nupkg", publish);
        Assert.Contains("-p:IyaPep=true", publish);
        // A pin that moved by itself would not be a pin: no build clones a branch.
        Assert.DoesNotContain("git clone", dockerfile);
        Assert.DoesNotContain("git clone", publish);
        var library = File.ReadAllText(Path.Combine(root, "src", "IyaSec.Saml2Sp", "IyaSec.Saml2Sp.csproj"));
        Assert.Contains("Condition=\"'$(IyaPep)' == 'true'\"", library);
        Assert.Contains("PrivateAssets=\"all\"", library);
    }

    static string Root()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "iya-pep.commit"))) return dir.FullName;
            dir = dir.Parent;
        }
        throw new InvalidOperationException("iya-pep.commit not found above " + AppContext.BaseDirectory);
    }
}
