using System.Diagnostics;
using System.Net.Sockets;

[assembly: Tls.Tests.RetryWhenRefusedAPort]

namespace Tls.Tests;

/// <summary>
/// Retries a test once if an explicit or implicit socket bind fails with SocketError.NoBufferSpaceAvailable (WSAENOBUFS).
/// </summary>
/// <remarks>
/// Windows hands out the ports of its dynamic range in turn and refuses a bind each time it wraps past ports that other processes hold, however few sockets are open; the socket tests bind hundreds of times a run, so limiting their parallelism would not help.
/// The next bind takes the next port, so one retry suffices; any other failure, or this one twice, fails the test.
/// </remarks>
public sealed class RetryWhenRefusedAPortAttribute() : RetryAttribute(1)
{
	public override Task<bool> ShouldRetry(TestContext context, Exception exception, int currentRetryCount)
	{
		return Task.FromResult(IsPortRefusal(exception));
	}

	/// <summary>Whether <paramref name="exception" />, or one inside it, is a SocketException of WSAENOBUFS that a bind threw.</summary>
	internal static bool IsPortRefusal(Exception exception)
	{
		return exception switch
		{
			SocketException { SocketErrorCode: SocketError.NoBufferSpaceAvailable } socket => new StackTrace(socket).GetFrames().Any(static frame => DiagnosticMethodInfo.Create(frame) is { Name: "DoBind", DeclaringTypeName: "System.Net.Sockets.Socket" }),
			AggregateException aggregate => aggregate.InnerExceptions.Any(IsPortRefusal),
			_ => exception.InnerException is { } inner && IsPortRefusal(inner)
		};
	}
}
