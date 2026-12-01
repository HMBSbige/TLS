namespace Tls.Engine;

/// <summary>
/// The datagram of the alert a session failed with.
/// A peer that missed it resends its flight, and each repeated record draws the alert again (RFC 9147, Section 5.10; RFC 6347, Section 4.2.7), at most once per <see cref="ResendInterval" />.
/// </summary>
/// <remarks>
/// It holds no session state, so a path can keep answering with it once the connection is released (<see cref="Connections.DatagramPath.HandOff" />).
/// Not thread-safe: the connection serializes access until the handoff, and the path's one receive loop afterwards.
/// <paramref name="sentAt" /> is a timestamp of the session's clock.
/// </remarks>
internal sealed class FailureAlert(byte[] datagram, TlsAlertLevel level, TlsAlertDescription description, long sentAt)
{
	public static readonly TimeSpan ResendInterval = TimeSpan.FromMilliseconds(100);

	private long _sentAt = sentAt;

	/// <summary>The sealed alert record; it is resent unchanged.</summary>
	public byte[] Datagram { get; } = datagram;

	/// <summary>Fatal, except warning for the close_notify at the key usage limit.</summary>
	public TlsAlertLevel Level { get; } = level;

	public TlsAlertDescription Description { get; } = description;

	/// <summary>
	/// Whether the alert may go out again at <paramref name="now" />, a timestamp of <paramref name="time" />, the clock of <c>sentAt</c>; if so, records it as sent then.
	/// </summary>
	public bool TryResend(TimeProvider time, long now)
	{
		if (time.GetElapsedTime(_sentAt, now) < ResendInterval)
		{
			return false;
		}

		_sentAt = now;
		return true;
	}
}
