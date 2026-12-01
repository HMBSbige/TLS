namespace Tls.Protocol;

/// <summary>The payloads of record_size_limit (RFC 8449, Section 4) and the deprecated max_fragment_length (RFC 6066, Section 4).</summary>
internal static class RecordSizeExtensions
{
	/// <summary>The smallest record_size_limit an endpoint may send (RFC 8449, Section 4).</summary>
	public const int MinRecordSizeLimit = 64;

	/// <summary>The largest 1.2 record_size_limit: 2^14 bytes (RFC 8449, Section 4).</summary>
	public const int MaxRecordSizeLimit12 = 1 << 14;

	/// <summary>The largest 1.3 record_size_limit: 2^14 + 1 bytes, as the limit includes the content type (RFC 8449, Section 4).</summary>
	public const int MaxRecordSizeLimit13 = (1 << 14) + 1;

	/// <summary>The highest record_size_limit an endpoint may send for the version (RFC 8449, Section 4).</summary>
	//= 8449-4-2
	public static int MaxRecordSizeLimit(Versions protocol)
	{
		return protocol is Versions.V13 ? MaxRecordSizeLimit13 : MaxRecordSizeLimit12;
	}

	public static byte[] WriteRecordSizeLimit(int limit)
	{
		return ExtensionCodec.WriteUInt16((ushort)limit);
	}

	/// <summary>Reads a RecordSizeLimit; a value below 64 is an illegal_parameter (RFC 8449, Section 4).</summary>
	//= 8449-4-10
	public static int ParseRecordSizeLimit(ReadOnlySpan<byte> data)
	{
		int limit = ExtensionCodec.ParseUInt16(data);
		return limit >= MinRecordSizeLimit ? limit : throw AlertException.IllegalParameter($"record_size_limit {limit} is below {MinRecordSizeLimit}.");
	}

	/// <summary>Writes a MaxFragmentLength: 2^9(1), 2^10(2), 2^11(3) or 2^12(4) (RFC 6066, Section 4).</summary>
	//= 6066-4-2
	public static byte[] WriteMaxFragmentLength(int length)
	{
		return [(byte)(int.Log2(length) - 8)];
	}

	/// <summary>Reads a MaxFragmentLength as bytes; a code other than 1 to 4 is an illegal_parameter (RFC 6066, Section 4).</summary>
	//= 6066-4-2 6066-4-5
	public static int ParseMaxFragmentLength(ReadOnlySpan<byte> data)
	{
		if (data.Length is not 1)
		{
			throw AlertException.Decode("max_fragment_length is not one byte.");
		}

		return data[0] is >= 1 and <= 4 ? 1 << (data[0] + 8) : throw AlertException.IllegalParameter($"max_fragment_length {data[0]} is none of 2^9, 2^10, 2^11 and 2^12.");
	}

	/// <summary>Checks a RecordSizeLimit option: null, or 64 to 2^14 + 1.</summary>
	//= 8449-4-2 8449-4-9
	public static int? ValidateRecordSizeLimit(int? limit, string name)
	{
		if (limit is { } value)
		{
			ArgumentOutOfRangeException.ThrowIfLessThan(value, MinRecordSizeLimit, name);
			ArgumentOutOfRangeException.ThrowIfGreaterThan(value, MaxRecordSizeLimit13, name);
		}

		return limit;
	}

	/// <summary>Checks a MaxFragmentLength option: null, 512, 1024, 2048 or 4096.</summary>
	public static int? ValidateMaxFragmentLength(int? length, string name)
	{
		if (length is not (null or 512 or 1024 or 2048 or 4096))
		{
			throw new ArgumentOutOfRangeException(name, length, "max_fragment_length takes 512, 1024, 2048 or 4096 bytes (RFC 6066, Section 4).");
		}

		return length;
	}
}
