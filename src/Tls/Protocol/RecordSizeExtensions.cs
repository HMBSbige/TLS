namespace Tls.Protocol;

/// <summary>The record_size_limit extension (RFC 8449, Section 4).</summary>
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
}
