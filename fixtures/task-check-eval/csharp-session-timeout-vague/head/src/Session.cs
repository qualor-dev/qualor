namespace Web;

public sealed class Session
{
    public static readonly TimeSpan IdleLimit = TimeSpan.FromMinutes(30);

    public DateTimeOffset LastSeen { get; private set; }

    public Session(DateTimeOffset now) => LastSeen = now;

    public void Touch(DateTimeOffset now) => LastSeen = now;

    public bool IsExpired(DateTimeOffset now) => now - LastSeen > IdleLimit;
}
