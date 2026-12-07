using Catalog;
using Xunit;

namespace Catalog.Tests;

public class ProductFilterTests
{
    private static readonly Product[] Products =
    {
        new("Garden Hose", "garden", 1500),
        new("Hose Clamp", "tools", 300),
        new("Rake", "garden", 1200),
    };

    [Fact]
    public void Text_matches_the_name_in_any_case()
    {
        var found = ProductFilter.Apply(Products, "hose", null).Select(p => p.Name);
        Assert.Equal(new[] { "Garden Hose", "Hose Clamp" }, found);
    }

    [Fact]
    public void Category_narrows_the_result()
    {
        var found = ProductFilter.Apply(Products, "hose", "garden").Select(p => p.Name);
        Assert.Equal(new[] { "Garden Hose" }, found);
    }

    [Fact]
    public void Without_text_every_product_is_kept()
    {
        var found = ProductFilter.Apply(Products, null, null).Select(p => p.Name);
        Assert.Equal(new[] { "Garden Hose", "Hose Clamp", "Rake" }, found);
    }
}
