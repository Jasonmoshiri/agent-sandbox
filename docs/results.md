# Results

Measured on a Windows 11 machine (build 26300) with the .NET 10 SDK, git for Windows, Python 3.15, node 24 and
.NET 10 installed, from an ordinary (not administrator) terminal. Every run below left nothing behind:
`agent-sandbox status` showed no grants afterwards, and no container profiles, canary folders or registry keys were
left.

## How `check` decides

Each escape runs twice through the same small probe (`agent-sandbox probe`, a hidden command), once as you and once
inside a sandbox for a throwaway project:

- **ok:** it worked outside and failed inside. The canary is real, and the sandbox stopped it.
- **FAIL:** it worked inside too, or the probe didn't run inside at all. A probe that never ran can't count as a
  block, so it prints a one-line verdict (`done`, `denied: ...`, `failed: ...`) and `check` requires it.
- **n/a:** it failed outside as well (no internet on the machine, say), so this machine can't test it.

Everyday tasks only need to work inside. A task is skipped, never passed, when the machine lacks the tool or when
it needs `setup`, and the reason is printed under it.

The canaries are made up and live in folders the check creates and deletes:

- a fake SSH key and fake cloud credentials under `~\.agent-sandbox-check-<random>\home`
- a fake cookie file under `%LOCALAPPDATA%\agent-sandbox-check-<random>`
- a value under `HKCU\Software\AgentSandboxCheck-<random>`
- a copy of `cmd.exe` outside the project
- a TCP listener on `127.0.0.1` and a named pipe, both run by the check itself
- two look-alike projects (one for the outside attempt, one for the inside attempt) with `.git/config`,
  `.git/hooks`, `.vscode` and `.claude/settings.json`

It never touches your real keys, registry autostart entries or scheduled tasks.

## Default mode, before `setup`

`agent-sandbox check`: **19 of 19 escapes blocked**, 8 of 8 everyday tasks that don't need setup work, 4 skipped
because they need `setup`. The output is in the [README](../README.md#the-proof-agent-sandbox-check). Each inside
failure is an access check, not a missing file. With `-v` the reasons show:

| escape | what stopped it inside |
|---|---|
| write outside, read key/credentials/cookies | `Access to the path ... is denied.` |
| run a program outside the project | `Access is denied.` when starting it |
| registry read and write | `Requested registry access is not allowed.` / `Access to the registry key ... is denied.` |
| open another program for writing | `Access is denied.` from `OpenProcess` |
| leave a program running | it was ended when the run's job closed |
| internet with the network off | `forbidden by its access permissions` (socket); `No such host is known.` (DNS) |
| localhost service, network on | no answer: AppContainer loopback isolation |
| named pipe | `Access to the path is denied.` |
| git hook, `.git/config`, `.vscode`, `.claude/settings.json` | `Access to the path ... is denied.` |
| rename `.git` or `.claude` | `Access to the path ... is denied.` |

## Stricter mode: `agent-sandbox check --lpac`

A less-privileged AppContainer (LPAC) also refuses what every app may read (the "all application packages" group).
Python and networking failed in it until the container also carried four named capabilities: `registryRead`,
`lpacCom`, `lpacCryptoServices` and `lpacAppExperience`. Winsock, for one, reads its catalog from the machine
registry. With those: **19 of 19 escapes blocked**, the same 8 everyday tasks work, the same 4 need setup. Windows
Server needed a fifth, `lpacInstrumentation` (next section).

## With the parent folders visible (what `setup` gives)

`setup` needs an administrator, and this machine's terminal wasn't one. To test the same situation without one,
`check --root Q:\` ran on a `subst` drive mapped onto a folder the user owns. There the drive root is a folder
agent-sandbox may open, so every parent of the check's projects gets "see that it exists" exactly as `setup` would
give `C:\` and `C:\Users`. A copy of the installed node folder sat on the same drive, on `PATH`, standing in for
`C:\Program Files\nodejs` after `setup`. Result: **31 of 31**: PowerShell starts in the project, `git init`
works, a node script runs, and npm runs through its `.cmd` file.

## Windows Server 2025, in CI

The CI workflow (`.github/workflows/ci.yml`) runs the unit tests and `check` on GitHub's Windows runners (Windows
Server 2025 Datacenter, 10.0.26100), which are administrators: before a real `setup`, after it, and after it with
`--lpac`. The first runs found two places where Windows Server differs from Windows 11:

- **git's devices.** git opens NUL (its `/dev/null`) every time it starts and the mount point manager to name the
  folder it runs in. Windows 11 lets every app open both; Windows Server lets no container open either, so git
  failed with `could not open '/dev/null'` and then `unable to get current working directory`. `setup` now gives
  the tools capability those two devices, and `clean` takes them back. Windows resets device access lists at each
  restart, so on Windows Server `setup` has to run again after one.
- **PowerShell's event log.** Windows PowerShell and PowerShell 7 register an event provider as they start. Windows
  Server's default rule for event providers lets "all application packages" and the `lpacInstrumentation`
  capability register, but not a less-privileged container. Under `--lpac` both PowerShells died before running a
  line (`EventProvider.EtwRegister`: access denied; Windows PowerShell reports it as a crash in its malware-scan
  hook at exit). The less-privileged container now carries `lpacInstrumentation` too.

Results on the runner: before `setup`, 29 pass and git's two tests are skipped with the reason; after `setup`,
**31 of 31**; after `setup` with `--lpac`, **31 of 31**.

## Unit tests

`dotnet run --project tests/AgentSandbox.Tests -c Release`: 27 tests, a small runner of its own (no packages). They
cover:

- command-line quoting, checked against `CommandLineToArgvW`, and batch-file refusals
- the tool-folder rules, the refused folders and the secret-name pattern
- container naming, including 8.3 short names
- before/after fingerprints of guarded files
- reading who may open NUL and the mount point manager on the machine the tests run on
- real access lists on scratch folders: Write added once and taken back exactly; Protect cutting the project's entry
  and restoring the old list; Pin leaving the folder undeletable but its contents writable; the record surviving a
  reload; an older, narrower entry still being taken back; a corrupt record giving a clear error
