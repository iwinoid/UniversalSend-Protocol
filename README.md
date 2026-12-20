# UniversalSend-Protocol

The LocalSend v2.2 protocol core used by UniversalSend Extended.

UniversalSend-Protocol is the transport-neutral part of [UniversalSend Extended](https://github.com/iwinoid/UniversalSend-Extended). It does not depend on UWP or Flutter. It contains the wire DTOs, HTTP/1.1 wire server and client, receive session state machine, certificate and PKCS#12 helpers, connection limits, QR encoding, and the web-share route handler.

This is not the official LocalSend project. The protocol description is maintained at [localsend/protocol](https://github.com/localsend/protocol).

## Install

Reference the project from another .NET project:

```powershell
git clone https://github.com/iwinoid/UniversalSend-Protocol.git
cd UniversalSend-Protocol
dotnet test
```

The library targets .NET Standard 2.0. Its only NuGet dependency is `Newtonsoft.Json` 13.0.3. The test project targets .NET 10.

### Dependencies

- .NET SDK 10 for the tests
- .NET Standard 2.0 compatible runtime for the library

## Usage

The main types use the `UniversalSend.Models.Protocol` namespace. Typical entry points are `HttpWireServer`, `LocalSendHttpRouter`, `ReceiveSessionManager`, `LocalSendV2Client`, `WinRtLocalSendV2Client`, and `WebShareHttpRouter`. UWP-specific TLS transport and storage adapters live in the main app repository.

```csharp
var sessions = new ReceiveSessionManager(pin: null, verifyChecksums: true);
var router = new LocalSendHttpRouter(sessions, host);
using (var server = new HttpWireServer(router.HandleAsync, IPAddress.Any, 53317))
{
    server.Start();
}
```

## Status

The library implements LocalSend v2.2: discovery metadata, register/info, prepare-upload, upload, cancel, prepare-download and download, plus the UWP app's HTTPS identity and certificate-policy helpers. It does not implement the experimental v3/WebRTC transport.

## Contributing

This is a personal project. Issues and suggestions can be sent to [@iwinoid](https://github.com/iwinoid). Pull requests are not accepted.

## License

MIT. See [LICENSE](LICENSE). Copyright (c) 2026 iwinoid.
