namespace Tls.Engine;

/// <summary>A datagram that a DTLS session queued for its caller to send.</summary>
/// <param name="Datagram">The datagram, which fills its array.</param>
/// <param name="OfFlight">
/// Whether the datagram carries flight records.
/// When a datagram is too big, the session drops and repacks these; one-shot records (an ACK, an alert, a path_response) stay as they are.
/// </param>
/// <param name="KeyUpdate">The message_seq of a KeyUpdate in the datagram, so only handing out that update can release application data.</param>
internal readonly record struct QueuedDatagram(byte[] Datagram, bool OfFlight, ushort? KeyUpdate = null);
