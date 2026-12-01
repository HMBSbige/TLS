using Microsoft.Win32.SafeHandles;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Bogo;

/// <summary>A Windows job object that terminates its processes when it closes, which it does at the latest when this process exits.</summary>
/// <remarks>
/// A runner that crashes leaves the shims it was starting suspended, and they keep the shim's executable locked, so the next build cannot replace it.
/// In a job they go with the runner: this process closes the job once the runner exits, whether or not they still hold its output, and Windows closes it when this process dies.
/// </remarks>
internal sealed partial class WindowsJob : ProcessBoundary
{
	private const int ExtendedLimitInformationClass = 9;

	private const uint KillOnJobClose = 0x2000;

	private nint _handle;

	private WindowsJob(nint handle)
	{
		this._handle = handle;
	}

	/// <summary>A job, or null on another platform or when Windows refuses one, which only loses the cleanup after a crash.</summary>
	public static unsafe WindowsJob? TryCreateJob()
	{
		if (!OperatingSystem.IsWindows())
		{
			return null;
		}

		nint job = CreateJobObject(0, null);
		if (job is 0)
		{
			return null;
		}

		ExtendedLimitInformation limits = new() { BasicLimitInformation = new BasicLimitInformation { LimitFlags = KillOnJobClose } };
		if (!SetInformationJobObject(job, ExtendedLimitInformationClass, &limits, (uint)sizeof(ExtendedLimitInformation)))
		{
			CloseHandle(job);
			return null;
		}

		return new WindowsJob(job);
	}

	/// <inheritdoc />
	/// <remarks>The process starts suspended, so that it runs nothing before it is in the job, and resumes after the assignment, whether or not Windows refused it.</remarks>
	public override bool Start(Process process, Action? beforeAssignment = null)
	{
		Debug.Assert(OperatingSystem.IsWindows(), "Only Windows creates a job.");
		process.StartInfo.StartSuspended = true;
		if (!process.Start())
		{
			throw new InvalidOperationException($"{process.StartInfo.FileName} did not start.");
		}

		try
		{
			beforeAssignment?.Invoke();
			bool assigned = AssignProcessToJobObject(_handle, process.SafeHandle);
			process.SafeHandle.Resume();
			return assigned;
		}
		catch
		{
			// A process left suspended would never exit.
			process.Kill();
			throw;
		}
	}

	public override void Dispose()
	{
		if (_handle is not 0)
		{
			CloseHandle(_handle);
			_handle = 0;
		}
	}

	[LibraryImport("kernel32.dll", EntryPoint = "CreateJobObjectW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
	private static partial nint CreateJobObject(nint attributes, string? name);

	[LibraryImport("kernel32.dll", SetLastError = true)]
	[return: MarshalAs(UnmanagedType.Bool)]
	private static unsafe partial bool SetInformationJobObject(nint job, int informationClass, void* information, uint length);

	[LibraryImport("kernel32.dll", SetLastError = true)]
	[return: MarshalAs(UnmanagedType.Bool)]
	private static partial bool AssignProcessToJobObject(nint job, SafeProcessHandle process);

	[LibraryImport("kernel32.dll", SetLastError = true)]
	[return: MarshalAs(UnmanagedType.Bool)]
	private static partial bool CloseHandle(nint handle);

	/// <summary>JOBOBJECT_BASIC_LIMIT_INFORMATION.</summary>
	[StructLayout(LayoutKind.Sequential)]
	private struct BasicLimitInformation
	{
		public long PerProcessUserTimeLimit;

		public long PerJobUserTimeLimit;

		public uint LimitFlags;

		public nuint MinimumWorkingSetSize;

		public nuint MaximumWorkingSetSize;

		public uint ActiveProcessLimit;

		public nuint Affinity;

		public uint PriorityClass;

		public uint SchedulingClass;
	}

	/// <summary>IO_COUNTERS.</summary>
	[StructLayout(LayoutKind.Sequential)]
	private struct IoCounters
	{
		public ulong ReadOperationCount;

		public ulong WriteOperationCount;

		public ulong OtherOperationCount;

		public ulong ReadTransferCount;

		public ulong WriteTransferCount;

		public ulong OtherTransferCount;
	}

	/// <summary>JOBOBJECT_EXTENDED_LIMIT_INFORMATION.</summary>
	[StructLayout(LayoutKind.Sequential)]
	private struct ExtendedLimitInformation
	{
		public BasicLimitInformation BasicLimitInformation;

		public IoCounters IoInfo;

		public nuint ProcessMemoryLimit;

		public nuint JobMemoryLimit;

		public nuint PeakProcessMemoryUsed;

		public nuint PeakJobMemoryUsed;
	}
}
