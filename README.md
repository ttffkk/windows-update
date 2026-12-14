# windows-update

Checks for a Windows PC. Nothing here installs updates or changes settings.

Open **PowerShell as administrator**, then copy each block.

## 1. Patch check

Checks for the fixes for CVE-2026-105519 (IIS) and CVE-2026-142748 (.NET Framework).

```powershell
Invoke-WebRequest -UseBasicParsing https://raw.githubusercontent.com/ttffkk/windows-update/main/check-windows-patches.ps1 -OutFile "$env:TEMP\check-windows-patches.ps1"
powershell -ExecutionPolicy Bypass -File "$env:TEMP\check-windows-patches.ps1"
```

The search for offered updates can take a few minutes. The last line is the summary.

## 2. TeamViewer check

```powershell
Get-Service *TeamViewer* | Format-Table Name, Status
Test-Path "C:\Program Files\TeamViewer", "C:\Program Files (x86)\TeamViewer"
Get-ChildItem C:\Users -Recurse -Filter "TeamViewer*.exe" -ErrorAction SilentlyContinue | Select-Object FullName
```

`False` twice and nothing else means no TeamViewer was found.

## 3. Can it run Windows 11?

```powershell
(Get-CimInstance Win32_Processor).Name
Get-Tpm | Select-Object TpmPresent, TpmReady
(Get-CimInstance -Namespace root\cimv2\Security\MicrosoftTpm -ClassName Win32_Tpm).SpecVersion
Confirm-SecureBootUEFI
Get-Service wuauserv | Select-Object Status, StartType
```

- **TPM:** `SpecVersion` has to start with `2.0`.
- **Secure Boot:** `True` is on, `False` is off. An error usually means the PC boots in legacy BIOS mode.
- **Processor:** compare the name with Microsoft's list of supported processors for Windows 11.
- **`wuauserv`:** this is the Windows Update service. If its start type is `Disabled`, the PC gets no updates.

On a modified Windows such as Atlas OS, some commands can fail because parts are removed or turned off. Keep the error message, it is useful too.
