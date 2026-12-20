# UniversalSend-Protocol

[![](https://img.shields.io/badge/powered_by-dsh-4D6BFE?style=flat-square&logo=deepseek&logoColor=white)](https://github.com/deepseek-ai/deepseek-harness)

The LocalSend v2.2 protocol core for [UniversalSend Extended](https://github.com/iwinoid/UniversalSend-Extended).

It contains the DTOs, HTTP wire server and client, receive session state machine, TLS certificate helpers, connection limits, QR encoder, fingerprint verification, and web-share router. UWP pages and WinRT adapters remain in the app repository.

## Install

The library targets .NET Standard 2.0. It has one NuGet dependency: `Newtonsoft.Json` 13.0.3. The tests target .NET 10.

```powershell
git clone https://github.com/iwinoid/UniversalSend-Protocol.git
cd UniversalSend-Protocol
dotnet test
```

## Status

The library implements LocalSend v2.2. It does not implement the v3/WebRTC transport.

## License

MIT. See [LICENSE](LICENSE). Copyright (c) 2026 iwinoid.
