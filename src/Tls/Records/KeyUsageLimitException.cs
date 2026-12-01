namespace Tls.Records;

/// <summary>A write key reached its record limit (RFC 9147, Section 4.5.3 and RFC 9325, Section 4.4), or a TLS read sequence number would wrap.</summary>
/// <remarks>The last record of a write key is reserved for an alert, so the session can still close with close_notify.</remarks>
internal sealed class KeyUsageLimitException() : Exception("The record key reached its usage limit.");
