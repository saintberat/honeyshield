<div align="center">
  <img src="HoneyShield.App/Assets/honeyshield.png" alt="HoneyShield Logo" width="108" />
  <h1>HoneyShield</h1>
  <p><strong>Real-time Honeypot &amp; Canary Endpoint Protection for Windows</strong></p>

  <p>
    <a href="https://github.com/saintberat/honeyshield/releases/latest">
      <img src="https://img.shields.io/github/v/release/saintberat/honeyshield?color=blue&label=Latest%20Release" alt="Latest Release" />
    </a>
    <img src="https://img.shields.io/badge/.NET-10.0-512BD4" alt=".NET 10" />
    <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D6" alt="Windows x64" />
    <a href="https://opensource.org/licenses/MIT">
      <img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT" />
    </a>
  </p>
</div>

---

**HoneyShield** is a decoy-based endpoint defense tool built in **C# (.NET 10)** to catch ransomware and credential stealers without relying on signature databases.

It plants realistic bait files (`!00_passwords.txt`, `crypto_wallet_seed.txt`, `.env.backup`, and custom decoys) in user directories and watches kernel file events through **ETW (Event Tracing for Windows)**. When an untrusted process touches a decoy file, HoneyShield suspends the entire process tree in milliseconds and isolates the executable inside an encrypted quarantine vault.

---

## 🚀 Download & Install

> **Prerequisite:** Requires **[.NET 10 Desktop Runtime (x64)](https://dotnet.microsoft.com/en-us/download/dotnet/10.0)** installed on Windows 10/11.

1. Download [**`HoneyShieldSetup.exe`**](https://github.com/saintberat/honeyshield/releases/latest/download/HoneyShieldSetup.exe) from [**Releases**](https://github.com/saintberat/honeyshield/releases/latest).
2. If Windows SmartScreen appears on first launch, click **More info → Run anyway**.
3. Confirm the target path in the installer (`C:\Program Files\HoneyShield`) and click **Install**. Desktop/Start Menu shortcuts and the Windows *Installed Apps* uninstaller entry are registered automatically.

---

## 🏗️ Architecture & Detection Pipeline

HoneyShield runs in user mode over the Windows kernel ETW session. It does not install a `.sys` kernel driver or require test-signing mode, so it avoids conflicts with kernel anti-cheat systems.

```
[Decoy Files on Disk]
         │
         ▼ (Kernel-File & Kernel-Process Events)
[EtwHoneypotSensor] ──> [Immediate NtSuspendProcess]
                                 │
                                 ▼
                  [ProcessInspector & AllowlistEngine]
             (Parent Attribution · WinVerifyTrust · Catalog Sign)
                                 │
              ┌──────────────────┼──────────────────┐
              ▼                  ▼                  ▼
      [Trusted / Self]    [Ask User Mode]    [Auto-Quarantine]
       Resume Process     Alert Dialog UI    Kill Tree + Clean
                                             Persistence + Vault
```

---

## ⚙️ Core Capabilities

- **Driverless Kernel ETW Sensor (`EtwHoneypotSensor`):** Tracks `Create`, `Read`, `Write`, `DeletePath`, and `RenamePath` events across `FileObject` handles and maps NT device paths (`\Device\HarddiskVolumeX`) back to Win32 drive paths.
- **Process Tree Containment (`ContainmentService`):** Enumerates child processes via `CreateToolhelp32Snapshot` and freezes or terminates the full tree using `NtSuspendProcess` / `NtResumeProcess`.
- **Signature & Parent Attribution (`ProcessInspector`, `AllowlistEngine`):** Verifies both embedded Authenticode and Windows `.cat` catalog signatures (`WinVerifyTrust` / `CryptCATAdmin`), attributes LOLBin activity (`powershell`, `cmd`, `wscript`) to parent processes, and filters routine Windows background noise.
- **AES-256-GCM Quarantine Vault (`QuarantineVaultService`):** Encrypts quarantined binaries with per-item keys protected via Windows DPAPI, supporting one-click restore or permanent deletion.
- **Persistence Cleanup (`PersistenceCleanerService`):** Scans and strips matching startup entries from `HKCU`/`HKLM` `Run` keys, Startup folders, and Scheduled Tasks during quarantine.
- **Self-Defense (`SelfDefenseService`):** Stores configuration, vault metadata, and `events.jsonl` audit logs under `%ProgramData%\HoneyShield` with Administrator-only write ACLs.

---

## 🛠️ Build from Source

```powershell
git clone https://github.com/saintberat/honeyshield.git
cd honeyshield

# Build the solution
dotnet build HoneyShield.slnx

# Run the xUnit test suite
dotnet test HoneyShield.Tests/HoneyShield.Tests.csproj

# Launch the WPF app (requests Administrator elevation via manifest)
dotnet run --project HoneyShield.App/HoneyShield.App.csproj
```

---

## 📁 Repository Layout

| Directory | Description |
| :--- | :--- |
| `HoneyShield.Core` | Kernel ETW sensor, process/signature inspection, tree containment, DPAPI/AES-256-GCM vault, persistence cleaner |
| `HoneyShield.App` | Dark-themed WPF desktop client, threat alert dialog, and system tray integration |
| `HoneyShield.Setup` | Self-extracting Windows installer and uninstaller (`HoneyShieldSetup.exe`) |
| `HoneyShield.Tests` | xUnit test suite covering path mapping, signatures, containment, vault encryption, and UI converters |
| `HoneyShield.Driver` | Optional WDK file-system minifilter (`IRP_MJ_CREATE`) C/INF source for lab environments |

---

## 📄 License

MIT License. See [LICENSE](LICENSE) for details.

<!-- sync-activity: 2026-12-05T17:04:50Z (7eb3e1f5) -->
