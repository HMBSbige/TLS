namespace Tls.BogoShim;

/// <summary>The BoGo shim, which BoringSSL's ssl/test/runner starts once per test to run the test's connections against the runner.</summary>
/// <remarks>
/// Exit codes follow ssl/test/PORTING.md: 0 on success, 1 on failure, 89 for a flag or feature the shim does not support.
/// eng/Bogo runs it alone with -bogo-capabilities to list what it can lack, and through the runner with -bogo-explain (<see cref="ShimExplanation" />).
/// </remarks>
internal static class Program
{
	private const int ExitFailure = 1;
	private const int ExitUnimplemented = 89;

	private static int Main(string[] args)
	{
		if (args is [Capabilities.Flag])
		{
			using Stream output = Console.OpenStandardOutput();
			Capabilities.WriteCatalog(output);
			return 0;
		}

		try
		{
			return Run(args);
		}
		catch (UnimplementedException exception)
		{
			Console.Error.WriteLine($"Unimplemented: {exception.Message}");
			return ExitUnimplemented;
		}
		catch (Exception exception)
		{
			Console.Error.WriteLine(ShimErrors.Describe(exception));
			return ExitFailure;
		}
	}

	private static int Run(string[] args)
	{
		// The -is-handshaker-supported probe controls whether the runner adds split-handshaker Hints tests.
		// The runner adds -shim-extra-flags to the probe too, so the shim answers before any flag can make it exit.
		if (args.Contains("-is-handshaker-supported"))
		{
			Console.WriteLine("No");
			return 0;
		}

		if (args.Contains(ShimExplanation.Flag))
		{
			return ShimExplanation.Run([.. args.Where(static argument => argument != ShimExplanation.Flag)]);
		}

		ShimConfig initial = ShimFlags.Parse(args, ConnectionKind.Initial);
		if (initial.IsQuic)
		{
			throw new UnimplementedException(Capabilities.Quic, "The library implements TLS and DTLS, but not QUIC.");
		}

		ShimConfig resume = ShimFlags.Parse(args, ConnectionKind.Resume);
		ManualClock clock = new();
		ShimContexts? contexts = null;
		PeerVerification verification = PeerVerification.None;
		try
		{
			for (int i = 0; i <= initial.ResumeCount; ++i)
			{
				ShimConfig config = i is 0 ? initial : resume;
				if (i > 0 && config.ResumptionDelaySeconds is not 0)
				{
					clock.Advance(TimeSpan.FromSeconds(config.ResumptionDelaySeconds));
				}

				// A server resumption that needs other options gets new contexts, as bssl_shim sets options per SSL.
				// They share the ticket keys, as bssl_shim's SSL_CTX does, while a resumption by session ID misses, as the cache stays with the old context.
				if (contexts is not null && config.IsServer && contexts.Key != config.ContextKey)
				{
					contexts.Dispose();
					contexts = null;
				}

				if (contexts is null)
				{
					contexts = ShimContexts.Create(config);
				}
				else
				{
					contexts.CheckResumption(config);
				}

				using ShimConnection connection = new(config, contexts, clock, isResume: i > 0, verification);
				try
				{
					connection.Run();
				}
				catch (Exception exception) when (exception is not UnimplementedException)
				{
					Console.Error.WriteLine(ShimErrors.Describe(exception));
					Console.Error.WriteLine($"Connection {i + 1} failed.");
					return ExitFailure;
				}

				verification = connection.Verification;
			}
		}
		finally
		{
			contexts?.Dispose();
		}

		return 0;
	}
}
