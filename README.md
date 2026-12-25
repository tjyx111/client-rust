# simple-vpn-client

Rust implementation of the simple VPN client.

Windows x64 开发入门请参阅[编译、打包与启动指南](docs/windows-build-run.md)。

Repository-wide development rules are defined in [AGENTS.md](AGENTS.md).

The authoritative implementation status, priorities, architecture plan, and
automated-test requirements are maintained in
[docs/project-progress.md](docs/project-progress.md).

The Windows entry points, control plane, packet handling, driver lifecycle,
and status interface are documented in [the current design](docs/current-design.md).

Run the local CI-equivalent S0 gate with:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify.ps1
```
