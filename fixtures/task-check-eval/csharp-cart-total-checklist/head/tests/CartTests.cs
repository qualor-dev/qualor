using Shop;
using Xunit;

namespace Shop.Tests;

public class CartTests
{
    [Fact]
    public void Adding_the_same_sku_twice_makes_one_line()
    {
        var cart = new Cart();
        cart.Add(new Line("A-1", 250, 1));
        cart.Add(new Line("A-1", 250, 2));
        var line = Assert.Single(cart.Lines);
        Assert.Equal(3, line.Quantity);
    }

    [Fact]
    public void Total_is_the_sum_of_unit_price_times_quantity()
    {
        var cart = new Cart();
        cart.Add(new Line("A-1", 250, 2));
        cart.Add(new Line("B-2", 100, 1));
        Assert.Equal(600, cart.TotalCents());
    }

    [Fact]
    public void A_quantity_of_zero_is_refused()
    {
        Assert.Throws<ArgumentException>(() => new Cart().Add(new Line("A-1", 250, 0)));
    }
}
