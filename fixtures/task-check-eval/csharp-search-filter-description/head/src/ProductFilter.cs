namespace Catalog;

public sealed record Product(string Name, string Category, int PriceCents);

public static class ProductFilter
{
    public static IEnumerable<Product> Apply(IEnumerable<Product> products, string? text, string? category)
    {
        var result = products;
        if (!string.IsNullOrWhiteSpace(text))
        {
            result = result.Where(p => p.Name.Contains(text.Trim(), StringComparison.OrdinalIgnoreCase));
        }
        if (!string.IsNullOrEmpty(category))
        {
            result = result.Where(p => p.Category == category);
        }
        return result;
    }
}
