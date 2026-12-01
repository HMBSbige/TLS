namespace Tls.Protocol;

/// <summary>A field too long for the length prefix <see cref="BufferWriter" /> writes for it.</summary>
/// <remarks>
/// Public API arguments are checked before encoding, so this exception means peer-supplied values do not fit.
/// The session fails with internal_error rather than letting it escape.
/// </remarks>
internal sealed class EncodingLimitException(long length, int limit) : ArgumentOutOfRangeException(null, $"A field of {length} bytes exceeds the limit of {limit} bytes of its encoding.");
