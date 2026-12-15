using System;
using System.Collections.Generic;
using System.ComponentModel;
using Qualor.VisualStudio.Core.Lsp;
using Xunit;

namespace Qualor.VisualStudio.Core.Tests;

public sealed class LoggingAndCrashTests
{
    [Theory]
    [InlineData("qlr_pat_Abc123XYZ", "qlr_pat_***")]
    [InlineData("qlr_prj_Abc123XYZ", "qlr_prj_***")]
    [InlineData("qlr_org_Abc123XYZ", "qlr_org_***")]
    [InlineData("qlr_at_Abc123XYZ", "qlr_at_***")]
    [InlineData("qlr_rt_Abc123XYZ", "qlr_rt_***")]
    [InlineData("qlr_oat_Abc123XYZ", "qlr_oat_***")]
    [InlineData("qlr_ort_Abc123XYZ", "qlr_ort_***")]
    [InlineData("qlr_oac_Abc123XYZ", "qlr_oac_***")]
    [InlineData("Authorization: Bearer secret.jwt.token", "Authorization: Bearer ***")]
    [InlineData("Authorization: bearer secret.jwt.token", "Authorization: Bearer ***")]
    [InlineData("\"Authorization\":\"Bearer tok123\"", "\"Authorization\":\"Bearer ***\"")]
    [InlineData("{\\\"h\\\":\\\"Bearer tok123\\\"}", "{\\\"h\\\":\\\"Bearer ***\\\"}")]
    [InlineData("nothing secret here", "nothing secret here")]
    public void RedactingLogger_Mask_RedactsTokensAndBearerValues(string input, string expected)
    {
        var masked = RedactingLogger.Mask(input);
        Assert.Equal(expected, masked);
        Assert.Equal(masked, RedactingLogger.Mask(masked));
    }

    [Fact]
    public void RedactingLogger_InfoWarnError_WriteMaskedLinesToSink()
    {
        var lines = new List<string>();
        var logger = new RedactingLogger(lines.Add);

        logger.Info("Using token qlr_pat_secret999");
        logger.Warn("Header Bearer topsecret");
        logger.Error("Auth failed", new InvalidOperationException("Refresh qlr_rt_xyz123 failed"));

        Assert.Equal(3, lines.Count);
        Assert.DoesNotContain("secret999", lines[0]);
        Assert.Contains("qlr_pat_***", lines[0]);
        Assert.DoesNotContain("topsecret", lines[1]);
        Assert.Contains("Bearer ***", lines[1]);
        Assert.DoesNotContain("xyz123", lines[2]);
        Assert.Contains("qlr_rt_***", lines[2]);
    }

    [Fact]
    public void CrashTracker_AllowsFourRestarts_StopsOnFifthCrash_AndResets()
    {
        var now = new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
        var tracker = new CrashTracker(() => now);

        Assert.Equal(5, CrashTracker.MaxCrashes);
        Assert.Equal("Qualor's analysis stopped after it crashed 5 times.", CrashTracker.StoppedAfterCrashesMessage);

        Assert.True(tracker.RecordCrash());
        now = now.AddSeconds(10);
        Assert.True(tracker.RecordCrash());
        now = now.AddSeconds(10);
        Assert.True(tracker.RecordCrash());
        now = now.AddSeconds(10);
        Assert.True(tracker.RecordCrash());
        now = now.AddSeconds(10);
        Assert.False(tracker.RecordCrash());

        tracker.Reset();
        Assert.True(tracker.RecordCrash());
    }

    [Fact]
    public void CrashTracker_ExpiresOldCrashesOutsideWindow()
    {
        var now = new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
        var tracker = new CrashTracker(() => now);

        for (var i = 0; i < 4; i++)
        {
            Assert.True(tracker.RecordCrash());
        }

        now = now.AddMinutes(4);
        Assert.True(tracker.RecordCrash());
    }

    [Theory]
    [InlineData(5)]
    [InlineData(577)]
    [InlineData(4551)]
    public void CrashTracker_ClassifyLaunchError_DetectsSmartAppControlWin32CodesWhenFileExists(int nativeErrorCode)
    {
        var ex = new Win32Exception(nativeErrorCode, "Blocked");
        var message = CrashTracker.ClassifyLaunchError(ex, @"C:\runtime\node.exe", fileExists: true);

        Assert.Contains("Windows blocked node.exe", message);
        Assert.Contains("Smart App Control", message);
    }

    [Theory]
    [InlineData(unchecked((int)0x80070005))]
    [InlineData(unchecked((int)0x800711C7))]
    public void CrashTracker_ClassifyLaunchError_DetectsBlockedHResultsWhenFileExists(int hresult)
    {
        var ex = new InvalidOperationException("Wrapped", new ExternalWithHrException("Access blocked", hresult));
        var message = CrashTracker.ClassifyLaunchError(ex, @"C:\bin\qualor.exe", fileExists: true);

        Assert.Contains("Windows blocked qualor.exe", message);
        Assert.Contains("Smart App Control", message);
    }

    [Fact]
    public void CrashTracker_ClassifyLaunchError_DoesNotReportSmartAppControlWhenFileMissingOrOtherError()
    {
        var accessDenied = new Win32Exception(5, "Access denied");
        var missingMsg = CrashTracker.ClassifyLaunchError(accessDenied, @"C:\runtime\node.exe", fileExists: false);
        Assert.DoesNotContain("Smart App Control", missingMsg);

        var otherEx = new Win32Exception(193, "Bad exe format with Bearer supersecret");
        var otherMsg = CrashTracker.ClassifyLaunchError(otherEx, @"C:\runtime\node.exe", fileExists: true);
        Assert.DoesNotContain("Smart App Control", otherMsg);
        Assert.DoesNotContain("supersecret", otherMsg);
        Assert.Contains("Bearer ***", otherMsg);
    }

    private sealed class ExternalWithHrException : Exception
    {
        public ExternalWithHrException(string message, int hr)
            : base(message)
        {
            HResult = hr;
        }
    }
}
