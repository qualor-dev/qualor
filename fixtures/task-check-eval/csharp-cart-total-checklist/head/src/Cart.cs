namespace Shop;

public sealed record Line(string Sku, int UnitCents, int Quantity);

public sealed class Cart
{
    private readonly List<Line> lines = new();

    public IReadOnlyList<Line> Lines => lines;

    public void Add(Line line)
    {
        if (line.Quantity <= 0)
        {
            throw new ArgumentException("The quantity must be at least 1.");
        }
        var existing = lines.FindIndex(l => l.Sku == line.Sku);
        if (existing >= 0)
        {
            var old = lines[existing];
            lines[existing] = old with { Quantity = old.Quantity + line.Quantity };
            return;
        }
        lines.Add(line);
    }

    public int TotalCents() => lines.Sum(l => l.UnitCents * l.Quantity);
}
