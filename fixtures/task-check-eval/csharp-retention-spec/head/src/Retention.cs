namespace Storage;

public sealed record StoredFile(string Path, DateTimeOffset UploadedAt, bool LegalHold);

public static class Retention
{
    public static readonly TimeSpan KeepFor = TimeSpan.FromDays(90);

    /// <summary>The files the nightly job deletes: older than 90 days and not under legal hold.</summary>
    public static IReadOnlyList<StoredFile> Expired(IEnumerable<StoredFile> files, DateTimeOffset now)
    {
        var expired = new List<StoredFile>();
        foreach (var file in files)
        {
            if (file.LegalHold)
            {
                continue;
            }
            if (now - file.UploadedAt > KeepFor)
            {
                expired.Add(file);
            }
        }
        return expired;
    }
}
