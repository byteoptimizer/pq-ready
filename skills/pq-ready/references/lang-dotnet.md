# .NET

Facts checked on 2026-12-07.

## Application crypto

- .NET 10 (generally available 2025-11-11) adds `MLKem`, `MLDsa`, `SlhDsa` and
  `CompositeMLDsa`. After release, `MLKem` and `MLDsa` are no longer marked
  `[Experimental]` (a few methods still are); `SlhDsa` and `CompositeMLDsa` are
  experimental (diagnostic SYSLIB5006).
- They need OpenSSL 3.5 or later on Linux, or Windows CNG with post-quantum
  support. They are not supported on macOS. SLH-DSA and Composite ML-DSA are
  not supported on Windows.
- .NET 11 (generally available 2026-11-10) adds `CompositeMLKem` and `Hpke`
  (experimental) and CMS with ML-KEM on non-Windows platforms.
- Check for platform support at startup and keep the classical path where it
  is missing.

## TLS

.NET uses the platform TLS stack: SChannel on Windows, OpenSSL on Linux.
- Windows SChannel supports `x25519_mlkem768` (and other ML-KEM groups) for TLS
  1.3, but does not enable them by default. Microsoft lists minimum builds of
  26100.8514 for Windows 11 24H2 and 25H2, 28000.2173 for 26H2 and 29550 for
  Windows Server 2025.
- On Linux we could not confirm from Microsoft's documentation whether
  `SslStream` keeps OpenSSL's default groups. With OpenSSL older than 3.5 it
  certainly cannot offer ML-KEM. Check the result with `pq_probe.py`.
- `SslProtocols.Tls12` alone, or `ServicePointManager.SecurityProtocol =
  SecurityProtocolType.Tls12`, caps TLS at 1.2 and rules out the hybrid. The
  scanner ignores `|=`, which adds a protocol instead of replacing the list.

## Sources

Checked on 2026-12-07.

- Post-quantum cryptography in .NET: https://devblogs.microsoft.com/dotnet/post-quantum-cryptography-in-dotnet/
- Cross-platform cryptography (platform support table): https://learn.microsoft.com/en-us/dotnet/standard/security/cross-platform-cryptography
- What's new in .NET 10 libraries: https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-10/libraries
- What's new in .NET 11 libraries: https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-11/libraries
- Announcing .NET 10: https://devblogs.microsoft.com/dotnet/announcing-dotnet-10/
- Announcing .NET 11: https://devblogs.microsoft.com/dotnet/announcing-dotnet-11/
- TLS supported groups in Windows 11 24H2 and later: https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later
