namespace Tls.Protocol;

internal readonly record struct PskIdentity(byte[] Identity, uint ObfuscatedTicketAge);
