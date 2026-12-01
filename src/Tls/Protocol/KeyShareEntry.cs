namespace Tls.Protocol;

/// <summary>A KeyShareEntry (RFC 9846, Section 4.3.8): a group and its key_exchange.</summary>
/// <remarks>
/// <see cref="ExtensionCodec.ParseClientKeyShares" /> slices <paramref name="KeyExchange" /> from the input to avoid copying hybrid keys larger than a kilobyte.
/// </remarks>
internal readonly record struct KeyShareEntry(ushort Group, ReadOnlyMemory<byte> KeyExchange);
