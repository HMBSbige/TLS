namespace Tls.Records;

/// <summary>
/// The record size bound the receiver of one direction negotiated: a record_size_limit (RFC 8449, Section 4), a max_fragment_length (RFC 6066, Section 4), or neither, which leaves the protocol maximum.
/// </summary>
/// <remarks>
/// A record_size_limit bounds only protected records, counting the inner content type and padding where the record has them (RFC 8449, Section 4; RFC 9146, Section 5).
/// A max_fragment_length bounds the content of every record, unprotected handshake records included (RFC 6066, Section 4).
/// A max_fragment_length also counts the inner content type and padding, sent or received (RFC 9846, Section 5.4, RFC 9147, Section 4, and RFC 9146, Section 4).
/// </remarks>
internal readonly record struct RecordSizeLimit
{
	private RecordSizeLimit(int value, bool isFragmentLength)
	{
		Value = value;
		IsFragmentLength = isFragmentLength;
	}

	/// <summary>The limit in bytes, or zero when neither extension was negotiated.</summary>
	public int Value { get; }

	public bool IsFragmentLength { get; }

	public static RecordSizeLimit FromRecordSizeLimit(int limit)
	{
		return new RecordSizeLimit(limit, isFragmentLength: false);
	}

	public static RecordSizeLimit FromMaxFragmentLength(int length)
	{
		return new RecordSizeLimit(length, isFragmentLength: true);
	}

	/// <summary>The most content one record may carry under <paramref name="keys" />, or unprotected when they are null.</summary>
	/// <remarks>The limit only lowers the protocol maximum: a higher one does not allow larger records (RFC 8449, Section 4).</remarks>
	//= 6066-4-7 6066-4-8 8449-4-1 8449-4-5
	public int GetMaxContentLength(RecordProtection? keys)
	{
		int maximum = keys?.MaxPlaintextLength ?? DtlsEngine.MaxPlaintextRecordSize;
		if (Value is 0 || (keys is null && !IsFragmentLength))
		{
			return maximum;
		}

		int limit = keys is { HasInnerContentType: true } ? Value - 1 : Value;
		return Math.Min(maximum, limit);
	}

	/// <summary>The longest plaintext a received protected record may decrypt to, counting its inner content type and padding where it has them.</summary>
	//= 6066-4-8 8449-4-7
	public int GetMaxProtectedPlaintextLength()
	{
		return Value is 0 ? int.MaxValue : Value;
	}
}
