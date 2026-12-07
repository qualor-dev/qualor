using System.Text;

namespace Contacts;

public static class PhoneNumber
{
    /// <summary>Turns a phone number as typed into +CC digits, or null when it is not a number.</summary>
    public static string? Normalize(string input, string defaultCountryCode)
    {
        // An extension after the number is read past; it is not kept anywhere yet.
        var extension = input.IndexOf("ext.", StringComparison.OrdinalIgnoreCase);
        var number = (extension >= 0 ? input[..extension] : input).Trim();
        var digits = new StringBuilder();
        foreach (var c in number)
        {
            if (char.IsDigit(c))
            {
                digits.Append(c);
            }
            else if (c != ' ' && c != '-' && c != '(' && c != ')' && c != '+')
            {
                return null;
            }
        }
        if (digits.Length < 7)
        {
            return null;
        }
        if (number.StartsWith('+'))
        {
            return "+" + digits;
        }
        var local = digits.ToString().TrimStart('0');
        return "+" + defaultCountryCode + local;
    }
}
