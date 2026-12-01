<#
.SYNOPSIS
Publishes and runs the NativeAOT smoke test for each selected framework.

.DESCRIPTION
The test completes in-memory TLS 1.3 and DTLS 1.3 handshakes, exchanges a message each way, and exits with code 1 on failure or when dynamic code is supported.
ILC roots the entire TLS assembly and treats trimming and AOT warnings as errors.
NativeAOT needs the C++ build tools of Visual Studio on Windows, and clang and the zlib headers on Linux (https://aka.ms/nativeaot-prerequisites).

.PARAMETER RuntimeIdentifier
A runtime identifier this host can execute, defaulting to the PowerShell runtime identifier.

.PARAMETER Framework
Target frameworks to publish, defaulting to all frameworks in the smoke test project.

.PARAMETER PackageVersion
The version of the TLS package in PackageDirectory to restore, as dotnet pack writes it; without it the program references src/Tls.
#>
[CmdletBinding()]
param
(
	[string] $RuntimeIdentifier = [System.Runtime.InteropServices.RuntimeInformation]::RuntimeIdentifier,

	[string[]] $Framework,

	[string] $PackageVersion,

	[string] $PackageDirectory = "$PSScriptRoot/../artifacts/package",

	[string] $OutputDirectory = "$PSScriptRoot/../artifacts/native-aot/$RuntimeIdentifier"
)

$ErrorActionPreference = 'Stop'
$project = [System.IO.Path]::GetFullPath("$PSScriptRoot/../tests/Tls.NativeAotSmoke/Tls.NativeAotSmoke.csproj")
$output = [System.IO.Path]::GetFullPath($OutputDirectory)
$frameworks = dotnet msbuild $project -nologo -getProperty:TargetFrameworks
if ($LASTEXITCODE -ne 0)
{
	throw "Reading the frameworks of $project failed with exit code $LASTEXITCODE."
}

$frameworks = "$frameworks".Trim() -split ';'
if (-not $Framework)
{
	$Framework = $frameworks
}

$unknown = @($Framework | Where-Object { $_ -notin $frameworks })
if ($unknown.Count -gt 0)
{
	throw "$($unknown -join ', ') is not a framework of the project, which are $($frameworks -join ', ')."
}

# A build of its own, which leaves artifacts/bin and artifacts/obj alone.
$arguments = @('-r', $RuntimeIdentifier, '--artifacts-path', "$output/build")
if ($PackageVersion)
{
	$packages = (Resolve-Path -LiteralPath $PackageDirectory).Path
	# A package packed again under the same version must not come from the cache of an earlier one.
	$hash = (Get-FileHash -LiteralPath (Join-Path $packages "TLS.$PackageVersion.nupkg")).Hash.Substring(0, 16)
	$arguments += "-p:TlsPackageVersion=$PackageVersion", "-p:RestoreAdditionalProjectSources=$packages", "-p:RestorePackagesPath=$output/packages/$hash"
}

$path = $env:PATH
try
{
	if ($IsWindows)
	{
		# The .NET 10 ILCompiler package finds the linker through vcvarsall.bat, which runs vswhere.exe by name from the Visual Studio Installer directory.
		# Where NoDefaultCurrentDirectoryInExePath is set, cmd does not search that directory, so it goes on PATH.
		$env:PATH = (Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer') + [System.IO.Path]::PathSeparator + $path
	}

	foreach ($target in $Framework)
	{
		$publish = "$output/$target"
		dotnet publish $project -f $target @arguments --output $publish
		if ($LASTEXITCODE -ne 0)
		{
			throw "The NativeAOT publish for $RuntimeIdentifier on $target failed with exit code $LASTEXITCODE."
		}

		& (Join-Path $publish ($IsWindows ? 'Tls.NativeAotSmoke.exe' : 'Tls.NativeAotSmoke'))
		if ($LASTEXITCODE -ne 0)
		{
			throw "The NativeAOT smoke test for $RuntimeIdentifier on $target failed with exit code $LASTEXITCODE."
		}
	}
}
finally
{
	$env:PATH = $path
}
