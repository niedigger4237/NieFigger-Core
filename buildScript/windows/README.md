# Windows x64 experiment — stage 1

Base: Android release 1.0.2's immutable NF Core pin `5b98d486532696626706ee117dca56e3384bef2e`.
No Android build files or Go runtime sources changed. The native Windows CLI uses the same checked-in modules and shared linker flags; Android-only DNS and native Naive/Cronet tags are deliberately omitted.

Run in PowerShell with Go 1.26.4 and Python 3.13:
```powershell
./buildScript/windows/build.ps1
python buildScript/windows/smoke.py dist/nf-core-windows/nf-core.exe
```

CI compiles and executes the Windows executable, validates configuration, proxies a loopback HTTP request, and runs native Auto Select and XHTTP/gRPC-lite tests. The smoke terminates the subprocess; graceful shutdown is not tested. No external test targets, administrator privileges or changes to Windows network settings are needed for the smoke.

Not yet validated: Wintun deployment, TUN stacks and routes, IPv6/DNS leak behavior, system proxy restoration, native Windows process rules, real remote protocols, network handover, suspend/resume, persistent DNS context (Android observer is unsupported on Windows), NaiveProxy, daemon/API integration, Windows 10 hardware/runtime, packaging and licensing review. Do not distribute as a production release. No release or Desktop integration is performed in this stage.
