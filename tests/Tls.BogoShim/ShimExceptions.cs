namespace Tls.BogoShim;

/// <summary>
/// A flag or feature that the shim cannot run.
/// The shim exits with 89 for it, which the runner counts as unimplemented, skipping the test.
/// </summary>
internal sealed class UnimplementedException(Capability capability, string message) : Exception(message)
{
	/// <summary>What the test lacks, by which eng/Bogo counts the skipped tests.</summary>
	public Capability Capability { get; } = capability;
}

/// <summary>A check that the test asked for failed, a flag is malformed, or the runner broke the framing.</summary>
internal sealed class ShimException(string message) : Exception(message);
