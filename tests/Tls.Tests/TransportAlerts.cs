namespace Tls.Tests;

/// <summary>Observes the alerts a transport, stream or pipe sends or receives; handlers run under its lock and must not call into it.</summary>
internal static class TransportAlerts
{
	public static void OnAlertSent(this DtlsTransport transport, Action<TlsAlert> sent)
	{
		transport.AlertObserved += Sent(sent);
	}

	public static void OnAlertReceived(this DtlsTransport transport, Action<TlsAlert> received)
	{
		transport.AlertObserved += Received(received);
	}

	public static void OnAlertSent(this TlsStream stream, Action<TlsAlert> sent)
	{
		stream.AlertObserved += Sent(sent);
	}

	public static void OnAlertReceived(this TlsStream stream, Action<TlsAlert> received)
	{
		stream.AlertObserved += Received(received);
	}

	public static void OnAlertSent(this TlsPipe pipe, Action<TlsAlert> sent)
	{
		pipe.AlertObserved += Sent(sent);
	}

	public static void OnAlertReceived(this TlsPipe pipe, Action<TlsAlert> received)
	{
		pipe.AlertObserved += Received(received);
	}

	private static Action<TlsAlert> Sent(Action<TlsAlert> sent)
	{
		return alert =>
		{
			if (!alert.IsReceived)
			{
				sent(alert);
			}
		};
	}

	private static Action<TlsAlert> Received(Action<TlsAlert> received)
	{
		return alert =>
		{
			if (alert.IsReceived)
			{
				received(alert);
			}
		};
	}
}
