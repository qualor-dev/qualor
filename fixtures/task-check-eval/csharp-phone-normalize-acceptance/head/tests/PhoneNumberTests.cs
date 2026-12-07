using Contacts;
using Xunit;

namespace Contacts.Tests;

public class PhoneNumberTests
{
    [Fact]
    public void Keeps_an_international_number_and_drops_the_formatting()
    {
        Assert.Equal("+358401234567", PhoneNumber.Normalize("+358 (40) 123-4567", "49"));
    }

    [Fact]
    public void Adds_the_default_country_code_and_drops_the_leading_zero()
    {
        Assert.Equal("+4915112345678", PhoneNumber.Normalize("0151 1234 5678", "49"));
    }

    [Fact]
    public void Text_that_is_not_a_number_gives_null()
    {
        Assert.Null(PhoneNumber.Normalize("call me", "49"));
    }
}
