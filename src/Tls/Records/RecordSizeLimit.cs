namespace Tls.Records;

/// <summary>The negotiated bound on protected plaintext, including any inner content type and padding (RFC 8449, Section 4).</summary>
internal readonly record struct RecordSizeLimit(int? Value)
{
	/// <summary>The most content one record may carry under <paramref name="keys" />, or unprotected when they are null.</summary>
	/// <remarks>The limit only lowers the protocol maximum: a higher one does not allow larger records (RFC 8449, Section 4).</remarks>
	//= 8449-4-1 8449-4-5
	public int GetMaxContentLength(RecordProtection? keys)
	{
		if (keys is null)
		{
			return DtlsEngine.MaxPlaintextRecordSize;
		}

		return Value is { } limit ? Math.Min(keys.MaxPlaintextLength, keys.HasInnerContentType ? limit - 1 : limit) : keys.MaxPlaintextLength;
	}

	/// <summary>The longest plaintext a received protected record may decrypt to, counting its inner content type and padding where it has them.</summary>
	//= 8449-4-7
	public int GetMaxProtectedPlaintextLength()
	{
		return Value ?? int.MaxValue;
	}
}
