namespace Web;

public sealed class Session
{
    public DateTimeOffset LastSeen { get; private set; }

    public Session(DateTimeOffset now) => LastSeen = now;

    public void Touch(DateTimeOffset now) => LastSeen = now;
}
