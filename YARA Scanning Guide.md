## YARA Scanning Guide

This guide shows how to scan:

- A complete filesystem or drive
- All local fixed drives
- All running processes

  The examples use the YARA rules file you downloaded from this repository, namely `rules.yar`.

  The rules file can be downloaded from the [Releases](https://github.com/bartblaze/Yara-rules/releases) section:
<img width="531" height="338" alt="image" src="https://github.com/user-attachments/assets/285c64ec-78ba-43bc-90a0-31b0cfaeaba5" />


> [!WARNING]
> **Important:** Run process-memory scans from an elevated PowerShell session (**Run as Administrator**) for the best coverage. Some protected Windows processes may still be inaccessible; this is expected.

---

## Prerequisites

Place the relevant executable and your rules file in the current working directory:

```text
.\yara64.exe
.\rules.yar
```

- Use **classic YARA** (`yara64.exe`) for filesystem and process-memory scanning.
- Use `yara.exe`, `yara32.exe` or other name depending on your Operating System, instead of `yara64.exe` if that is the name of your YARA executable.

---

## Scan a Filesystem or Disk

> [!WARNING]
> **Important:** scanning a whole drive, especially large drives, may take a long time. In most cases, scanning the whole root, recursively, of **C:\Users** is sufficient.


Scan the full `C:` drive recursively:

```powershell
.\yara64.exe -r -s .\rules.yar C:\
```

Save console output to a log file:

```powershell
.\yara64.exe -r -s .\rules.yar C:\ 2>&1 | Tee-Object -FilePath .\yara-filesystem-results.txt
```

Use four threads, set a 60-second timeout per file, and skip files over 1 GB:

```powershell
.\yara64.exe -r -s -p 4 -a 60 -z 1GB .\rules.yar C:\ 2>&1 | Tee-Object -FilePath .\yara-filesystem-results.txt
```

### YARA options

| Option | Description |
|---|---|
| `-r` | Scan directories recursively. |
| `-s` | Print the strings that triggered each match. |
| `-p 4` | Use four scanning threads. |
| `-a 60` | Stop scanning an individual file after 60 seconds. |
| `-z 1GB` | Skip files larger than 1 GB. |

---

## Scan All Local Fixed Drives

This scans local fixed disks such as `C:` and `D:`. It excludes removable drives, CD/DVD drives, and mapped network drives.

```powershell
Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
    & .\yara64.exe -r -s .\rules.yar ($_.DeviceID + '\')
} 2>&1 | Tee-Object -FilePath .\yara-all-fixed-drives-results.txt
```

---

## Scan a Single Process with YARA

YARA can scan process memory by using a process ID (PID) as the scan target.

For example, to scan PID `1234`:

```powershell
.\yara64.exe -s .\rules.yar 1234
```

Find a process ID:

```powershell
Get-Process | Sort-Object ProcessName | Select-Object Id, ProcessName
```

You can also use Task Manager > Details tab to find currently running processes and their PID.

---

## Scan All Running Processes with YARA

Scan every running process and save the output to a text file:

```powershell
Get-Process | Sort-Object Id | ForEach-Object {
    "`n=== Process: $($_.ProcessName) | PID: $($_.Id) ==="
    & .\yara64.exe -s .\rules.yar $_.Id 2>&1
} | Tee-Object -FilePath .\yara-process-results.txt
```

A quieter version that suppresses error output:

```powershell
Get-Process | ForEach-Object {
    & .\yara64.exe -s .\rules.yar $_.Id 2>$null
} | Tee-Object -FilePath .\yara-process-results.txt
```

> **Note:** Suppressing errors is useful for clean output, but it can hide access-denied messages and other scan failures. Use the first command during investigations where scan coverage matters.


## Reviewing results

A YARA match is an investigation lead, not automatically proof of malicious activity. For each matching file or process, review, if possible:

- Rule name and matched strings
- File path
- Process name and PID
- Process command line
- Parent process
- File hash
- Digital signature and signer
- Network connections
- Persistence mechanisms
- EDR or antivirus telemetry

---

If you are unsure of what to do next, feel free to reach out.

## References

- [Classic YARA command-line documentation](https://yara.readthedocs.io/en/latest/commandline.html)

## Further questions?

Contact me on Twitter / X: https://x.com/bartblaze or via the form on my blog: https://bartblaze.blogspot.com/
