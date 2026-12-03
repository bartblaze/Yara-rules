## YARA and YARA-X Scanning Guide

This guide shows how to scan:

- A complete filesystem or drive
- All local fixed drives
- All running processes

  The examples use the YARA rules file you downloaded from this repository, namely `rules.yar`.

  This rules file can be downloaded from the [Actions](https://github.com/bartblaze/Yara-rules/actions) tab > Choose the last workflow run > Artifacts. Scroll down and you will be able to download, but you must be logged in to Github:

![image](https://github.com/user-attachments/assets/904aa2af-8b91-4c01-97b4-db24f9659005)

> [!WARNING]
> **Important:** Run process-memory scans from an elevated PowerShell session (**Run as Administrator**) for the best coverage. Some protected Windows processes may still be inaccessible; this is expected.

---

## Prerequisites

Place the relevant executable and your rules file in the current working directory:

```text
.\yara64.exe
.\yr.exe
.\rules.yar
```

- Use **classic YARA** (`yara64.exe`) for filesystem and process-memory scanning.
- Use **YARA-X** (`yr.exe`) for filesystem scanning.
- Use `yara.exe` instead of `yara64.exe` if that is the name of your YARA executable.

---

## Scan a Filesystem or Disk

> [!WARNING]
> **Important:** scanning a whole drive, especially large drives, may take a long time. In most cases, scanning the whole root, recursively, of C:\Users is sufficient.


### Classic YARA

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

### Classic YARA options

| Option | Description |
|---|---|
| `-r` | Scan directories recursively. |
| `-s` | Print the strings that triggered each match. |
| `-p 4` | Use four scanning threads. |
| `-a 60` | Stop scanning an individual file after 60 seconds. |
| `-z 1GB` | Skip files larger than 1 GB. |

---

## Scan a Filesystem or Disk with YARA-X

Scan the full `C:` drive recursively:

```powershell
.\yr.exe scan --recursive --print-strings .\rules.yar C:\
```

Save matches as NDJSON, which is convenient for later parsing or ingestion into analysis tooling:

```powershell
.\yr.exe scan --recursive --print-strings --output-format ndjson .\rules.yar C:\ > .\yarax-filesystem-results.ndjson
```

Use resource limits for a less disruptive scan:

```powershell
.\yr.exe scan --recursive --threads 4 --cpu-limit 50 --timeout 60 --skip-larger 1073741824 --print-strings --output-format ndjson .\rules.yar C:\ > .\yarax-filesystem-results.ndjson
```

### YARA-X options

| Option | Description |
|---|---|
| `--recursive` | Scan subdirectories recursively. |
| `--print-strings` | Print the matching strings/patterns. |
| `--threads 4` | Use four scanning threads. |
| `--cpu-limit 50` | Limit the scanner to 50% CPU usage. |
| `--timeout 60` | Stop scanning an individual file after 60 seconds. |
| `--skip-larger 1073741824` | Skip files larger than 1 GB, specified in bytes. |
| `--output-format ndjson` | Output results as newline-delimited JSON. |

---

## Scan All Local Fixed Drives

This scans local fixed disks such as `C:` and `D:`. It excludes removable drives, CD/DVD drives, and mapped network drives.

### Classic YARA

```powershell
Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
    & .\yara64.exe -r -s .\rules.yar ($_.DeviceID + '\')
} 2>&1 | Tee-Object -FilePath .\yara-all-fixed-drives-results.txt
```

### YARA-X

```powershell
Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
    & .\yr.exe scan --recursive --print-strings --output-format ndjson .\rules.yar ($_.DeviceID + '\')
} > .\yarax-all-fixed-drives-results.ndjson
```

> **Note:** The YARA-X command writes output from all drives to a single NDJSON file.

---

## Scan a Single Process with Classic YARA

Classic YARA can scan process memory by using a process ID (PID) as the scan target.

For example, to scan PID `1234`:

```powershell
.\yara64.exe -s .\rules.yar 1234
```

Find a process ID:

```powershell
Get-Process | Sort-Object ProcessName | Select-Object Id, ProcessName
```

---

## Scan All Running Processes with Classic YARA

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

---

## YARA-X Process Scanning

The YARA-X CLI currently documents scanning files and directories, but not scanning a process directly by PID.

Use **classic YARA** for process-memory scanning:

```powershell
.\yara64.exe -s .\rules.yar <PID>
```

Use **YARA-X** for filesystem scans:

```powershell
.\yr.exe scan --recursive .\rules.yar C:\
```

---

## Recommended Investigation Workflow

### 1. Scan the filesystem using YARA-X

```powershell
.\yr.exe scan --recursive --threads 4 --cpu-limit 50 --timeout 60 --skip-larger 1073741824 --print-strings --output-format ndjson .\rules.yar C:\ > .\filesystem-results.ndjson
```

### 2. Scan all running process memory using classic YARA

```powershell
Get-Process | Sort-Object Id | ForEach-Object {
    "`n=== Process: $($_.ProcessName) | PID: $($_.Id) ==="
    & .\yara64.exe -s .\rules.yar $_.Id 2>&1
} | Tee-Object -FilePath .\process-memory-results.txt
```

### 3. Review each hit

A YARA match is an investigation lead, not automatically proof of malicious activity. For each matching file or process, review:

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

## References

- [Classic YARA command-line documentation](https://yara.readthedocs.io/en/latest/commandline.html)
- [YARA-X CLI documentation](https://virustotal.github.io/yara-x/docs/cli/commands/)

## Further questions?

Contact me on Twitter / X: https://x.com/bartblaze or via the form on my blog: https://bartblaze.blogspot.com/ .
