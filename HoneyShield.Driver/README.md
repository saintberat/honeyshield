# HoneyShield.Driver

Optional Windows File System Minifilter (`HoneyShieldFilter.sys`) for pre-operation (`IRP_MJ_CREATE` / `IRP_MJ_SET_INFORMATION`) interception via `FltMgr`.

`HoneyShield.Driver` is excluded from `HoneyShield.slnx` because compiling a kernel-mode driver requires the **Windows Driver Kit (WDK)** (`fltkernel.h`, `fltMgr.lib`), and loading it on retail Windows 10/11 x64 requires Microsoft Hardware Dev Center attestation signing. By default, HoneyShield runs in user mode via `EtwHoneypotSensor` + `NtSuspendProcess` without installing any `.sys` driver.

## Building with WDK

1. Install Visual Studio with C++ desktop workload, Spectre-mitigated libraries, Windows SDK, and matching WDK.
2. Create an `x64` Empty WDM / Filter Driver project referencing `HoneyShieldFilter.c` and `HoneyShieldFilter.inf`, linking `$(IFSKIT_LIB_PATH)\fltMgr.lib`.
3. Build `Release | x64` and sign `HoneyShieldFilter.sys` + `HoneyShieldFilter.cat`.
4. Install and load from an elevated prompt:
   ```bat
   pnputil /add-driver HoneyShieldFilter.inf /install
   fltmc load HoneyShieldMinifilter
   ```
When `\HoneyShieldFilterPort` is active, `MinifilterStatusProbe` in `HoneyShield.Core` detects the driver automatically.
