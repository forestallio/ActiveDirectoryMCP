using System.Management.Automation;
using System.Security.Principal;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.PowerShell;

namespace ActiveDirectoryMCP.Tests;

public sealed class PsValueConverterTests
{
    [Fact]
    public void ConvertsCommonDirectoryValueTypes()
    {
        var item = new PSObject();
        item.Properties.Add(new PSNoteProperty("sid", new SecurityIdentifier("S-1-5-32-544")));
        item.Properties.Add(new PSNoteProperty("guid", Guid.Empty));
        item.Properties.Add(new PSNoteProperty("when", new DateTime(2026, 11, 29, 10, 0, 0, DateTimeKind.Utc)));
        item.Properties.Add(new PSNoteProperty("bytes", new byte[] { 1, 2, 3 }));
        item.Properties.Add(new PSNoteProperty("list", new List<string> { "a", "b" }));
        item.Properties.Add(new PSNoteProperty("PropertyNames", new[] { "skip" }));

        var record = PsValueConverter.ToRecord(item, trim: false);

        Assert.Equal("S-1-5-32-544", record["sid"]);
        Assert.Equal(Guid.Empty, record["guid"]);
        Assert.Equal(new DateTimeOffset(2026, 11, 29, 10, 0, 0, TimeSpan.Zero), record["when"]);
        Assert.Equal("AQID", record["bytes"]);
        Assert.Equal(["a", "b"], Assert.IsType<List<object?>>(record["list"]));
        Assert.False(record.ContainsKey("PropertyNames"));
    }

    [Fact]
    public void TrimSummarizesLargeBinaryAndLongLists()
    {
        var item = new PSObject();
        item.Properties.Add(new PSNoteProperty("photo", new byte[PsValueConverter.TrimmedBinaryBytes + 1]));
        item.Properties.Add(new PSNoteProperty("member", Enumerable.Range(0, PsValueConverter.TrimmedValueCount + 5).Select(i => $"CN=u{i}").ToList()));

        var trimmed = PsValueConverter.ToRecord(item, trim: true);
        var full = PsValueConverter.ToRecord(item, trim: false);

        Assert.StartsWith("[binary value", Assert.IsType<string>(trimmed["photo"]), StringComparison.Ordinal);
        var list = Assert.IsType<List<object?>>(trimmed["member"]);
        Assert.Equal(PsValueConverter.TrimmedValueCount + 1, list.Count);
        Assert.Contains("5 more values omitted", Assert.IsType<string>(list[^1]), StringComparison.Ordinal);
        Assert.Equal(PsValueConverter.TrimmedValueCount + 5, Assert.IsType<List<object?>>(full["member"]).Count);
    }

    [Fact]
    public void ScalarOutputBecomesValue() => Assert.Equal("<xml/>", PsValueConverter.ToRecord(new PSObject("<xml/>"), trim: false)["Value"]);
}

public sealed class ErrorClassificationTests
{
    [Theory]
    [InlineData("The size limit for this request was exceeded.", AdErrorKind.SizeLimit)]
    [InlineData("Cannot find an object with identity: 'x' under: 'DC=corp'.", AdErrorKind.NotFound)]
    [InlineData("Insufficient access rights to perform the operation", AdErrorKind.AccessDenied)]
    [InlineData("The server has returned the following error: invalid enumeration context.", AdErrorKind.Transient)]
    [InlineData("Unable to contact the server. This may be because this server does not exist", AdErrorKind.Transient)]
    [InlineData("The \"Test GPO\" GPO was not found in the corp.example domain.", AdErrorKind.NotFound)]
    [InlineData("A GPO with ID {1} was not found in the corp.example domain.", AdErrorKind.NotFound)]
    [InlineData("The following Group Policy registry setting was not found: \"HKEY_LOCAL_MACHINE\\Software\\X Y\".", AdErrorKind.NotFound)]
    [InlineData("The GPO does not have a security principal of type Group named \"G\".", AdErrorKind.NotFound)]
    [InlineData("Something else", AdErrorKind.Other)]
    public void Messages_MapToKinds(string message, AdErrorKind expected) =>
        Assert.Equal(expected, SerialRunspaceExecutor.Classify("Get-ADObject", new InvalidOperationException(message), message).Kind);
}
