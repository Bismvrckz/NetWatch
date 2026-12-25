# NetWatch

A lightweight Windows app that shows every inbound and outbound network connection on your PC, which program made it, and why it might be worth a look.

![Overview tab](design/ui-preview/overview.png)

*The screenshot shows demo data.*

## What it does

- **Sees short-lived connections.** It listens to Windows kernel network events (ETW) and also checks the connection tables every few seconds, so a connection that lasts a few milliseconds is still recorded. If Windows drops events, NetWatch shows how many.
- **Explains every verdict.** Connections are marked Suspicious, Unusual, App, Windows or Local, always with the reasons: an unsigned program running from a temp folder, a system file name in the wrong place, a port often used by malware, very regular "beaconing", and so on.
- **Names the program.** Path, digital signature, Windows service, parent process and domain name.
- **Sits in the tray.** The background process used about 13 MB of RAM and well under 1% of a CPU core on the author's PC. The dashboard is a separate process (about 130 MB) that is gone when you close the window.
- **Quarantine, only when you ask.** Right-click a connection to block its program in Windows Firewall and stop it. Nothing is deleted, and you can release it at any time. NetWatch never blocks anything on its own.
- **Optional file check.** Flagged programs can be checked with Microsoft Defender (local) or VirusTotal (with your own API key).

## Privacy

NetWatch has no telemetry and no account. It makes no internet connection unless you turn on VirusTotal checks. Then it sends only the SHA-256 hash of flagged programs, never the file.

Logs and settings stay in `C:\ProgramData\NetWatch`. Only administrators can change that folder, but **other users of the same PC can read the logs**. The VirusTotal key is encrypted and not readable by other users.

## Install

You need 64-bit Windows. It is developed and tested on Windows 11 only.

There is no ready-made download yet, so build it first (see below), then run this in the project folder:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

This copies NetWatch to `C:\Program Files\NetWatch`, adds it to the Start menu and starts it. To remove it, add `-Uninstall`. Your settings and logs are kept.

Good to know:

- **It needs administrator rights**, because Windows only gives kernel network events to administrators.
- **The exe is not code-signed**, so Windows may show an "unknown publisher" warning.
- **"Start with Windows" only works from Program Files.** It starts NetWatch as administrator without asking, so the exe must be somewhere other programs cannot replace it.
- On first start NetWatch asks whether it may turn on the Windows audit policy "Filtering Platform Connection". It is needed to see ping (ICMP) and raw sockets. The old policy is restored when NetWatch exits. You can say no; everything else still works.

## What it cannot see

- Traffic from kernel drivers shows up as PID 4 (System), not as the driver.
- Malware with its own network driver (a rootkit) can bypass the Windows network stack completely. No program running on the same PC can promise to catch that; only something outside it, such as your router, can.
- It does not look inside the traffic, only at who talks to whom.
- A verdict is a hint based on rules, not proof. Normal programs get flagged sometimes, and a clean verdict does not mean a program is safe.

## Build

Install [Rust](https://rustup.rs) and the Visual Studio Build Tools with the "Desktop development with C++" workload, then:

```powershell
cargo test --lib
```

```powershell
cargo build --release
```

The result is `target\release\netwatch.exe`. It needs no extra runtime on other PCs.

## More

- [docs/BUILD-INSTRUCTIONS.md](docs/BUILD-INSTRUCTIONS.md): the original build plan (Indonesian)
- [REPORT.md](REPORT.md) and [ROADMAP.md](ROADMAP.md): progress and test results (Indonesian)

## License

[MIT](LICENSE)
