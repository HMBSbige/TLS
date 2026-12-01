using System.Buffers;

namespace Tls.Protocol;

/// <summary>DNS host name syntax, for an ECHConfig public_name and a client's target host.</summary>
internal static class HostNames
{
	/// <summary>RFC 1035, Section 2.3.4.</summary>
	public const int MaxLabelLength = 63;

	/// <summary>The longest name without the root's trailing dot: 255 wire octets less the first label's length octet and the root's, as each dot stands for one of the other length octets (RFC 1035, Section 2.3.4).</summary>
	public const int MaxNameLength = 253;

	private static readonly SearchValues<byte> LdhCharacters = SearchValues.Create("-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"u8);

	private static readonly SearchValues<byte> LdhAndUnderscoreCharacters = SearchValues.Create("-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"u8);

	private static readonly SearchValues<byte> HexadecimalCharacters = SearchValues.Create("0123456789ABCDEFabcdef"u8);

	/// <summary>
	/// Whether <paramref name="name" /> is at most <paramref name="maxLength" /> bytes of dot-separated LDH labels (RFC 5890, Section 2.3.1), plus underscores when <paramref name="underscores" />, with no trailing dot.
	/// Its last label is neither all digits nor "0x" or "0X" followed by zero or more hex digits, so it cannot parse as an IPv4 address (RFC 9849, Section 6.1.7).
	/// </summary>
	public static bool IsDnsName(ReadOnlySpan<byte> name, int maxLength, bool underscores)
	{
		if (name.IsEmpty || name.Length > maxLength)
		{
			return false;
		}

		SearchValues<byte> characters = underscores ? LdhAndUnderscoreCharacters : LdhCharacters;
		ReadOnlySpan<byte> label;
		while (true)
		{
			int dot = name.IndexOf((byte)'.');
			label = dot < 0 ? name : name.Slice(0, dot);
			if (label.IsEmpty || label.Length > MaxLabelLength || label[0] is (byte)'-' || label[^1] is (byte)'-' || label.ContainsAnyExcept(characters))
			{
				return false;
			}

			if (dot < 0)
			{
				break;
			}

			name = name.Slice(dot + 1);
		}

		bool digits = !label.ContainsAnyExceptInRange((byte)'0', (byte)'9');
		bool hexadecimal = label is [(byte)'0', (byte)'x' or (byte)'X', ..] && !label.Slice(2).ContainsAnyExcept(HexadecimalCharacters);
		return !digits && !hexadecimal;
	}
}
