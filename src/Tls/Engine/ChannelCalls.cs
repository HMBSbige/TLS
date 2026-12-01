using System.Threading.Channels;

namespace Tls.Engine;

/// <summary>
/// Channel reads and writes with a cancelable token, working around a .NET 10 channel race.
/// Behaves like <see cref="ChannelReader{T}.ReadAsync" /> and <see cref="ChannelWriter{T}.WriteAsync" />.
/// </summary>
/// <remarks>
/// <para>
/// A .NET 10 channel records that a waiting operation is cancelable only after its token registration returns (https://github.com/dotnet/runtime/issues/132094).
/// Cancellation during registration can allow a second completion, losing an item handed to a canceled reader, delivering an item from a canceled writer, or running continuations twice.
/// The .NET 11 build calls the channel directly because the runtime includes the registration fix (https://github.com/dotnet/runtime/pull/132230).
/// </para>
/// <para>
/// The channel gets a private token, and the caller's token is linked to it only after the channel call returns, when the registration is done.
/// The caller still sees its own token's OperationCanceledException.
/// </para>
/// </remarks>
internal static class ChannelCalls
{
	/// <summary>On cancellation it takes no item, so the next item goes to the next read.</summary>
	public static ValueTask<T> ReadAsync<T>(ChannelReader<T> reader, CancellationToken cancellationToken)
	{
#if NET11_0_OR_GREATER
		return reader.ReadAsync(cancellationToken);
#else
		return cancellationToken.CanBeCanceled ? ReadCancelablyAsync(reader, cancellationToken) : reader.ReadAsync(cancellationToken);
#endif
	}

	/// <summary>On cancellation the channel keeps nothing of the item.</summary>
	public static ValueTask WriteAsync<T>(ChannelWriter<T> writer, T item, CancellationToken cancellationToken)
	{
#if NET11_0_OR_GREATER
		return writer.WriteAsync(item, cancellationToken);
#else
		return cancellationToken.CanBeCanceled ? WriteCancelablyAsync(writer, item, cancellationToken) : writer.WriteAsync(item, cancellationToken);
#endif
	}

#if !NET11_0_OR_GREATER
	private static async ValueTask<T> ReadCancelablyAsync<T>(ChannelReader<T> reader, CancellationToken cancellationToken)
	{
		cancellationToken.ThrowIfCancellationRequested();
		if (reader.TryRead(out T? item))
		{
			return item;
		}

		using CancellationTokenSource registered = new();
		ValueTask<T> read = reader.ReadAsync(registered.Token);
		using (Link(cancellationToken, registered))
		{
			try
			{
				return await read.ConfigureAwait(false);
			}
			catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
			{
				throw new OperationCanceledException(cancellationToken);
			}
		}
	}

	private static async ValueTask WriteCancelablyAsync<T>(ChannelWriter<T> writer, T item, CancellationToken cancellationToken)
	{
		cancellationToken.ThrowIfCancellationRequested();
		if (writer.TryWrite(item))
		{
			return;
		}

		using CancellationTokenSource registered = new();
		ValueTask write = writer.WriteAsync(item, registered.Token);
		using (Link(cancellationToken, registered))
		{
			try
			{
				await write.ConfigureAwait(false);
			}
			catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
			{
				throw new OperationCanceledException(cancellationToken);
			}
		}
	}

	/// <summary>Links the caller's token to <paramref name="registered" />, canceling at once if it is already canceled.</summary>
	private static CancellationTokenRegistration Link(CancellationToken cancellationToken, CancellationTokenSource registered)
	{
		return cancellationToken.UnsafeRegister(static source => ((CancellationTokenSource)source!).Cancel(), registered);
	}
#endif
}
