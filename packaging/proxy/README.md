# lodeline-proxy

`lodeline-proxy` is an experimental MCP relay that records tool calls and never blocks
them (observe only). Run `lodeline-proxy --version` to see its release.

This archive is for Linux only (x86_64 and aarch64, static musl). It holds the binary,
`proxy.example.yaml`, `LICENSE` and `NOTICE`. It installs no service and starts nothing.

The `.deb` and `.rpm` packages ship a systemd unit that stays disabled and no live config.
`install.sh` does not install the proxy, and there is no macOS or Windows build.

Setup, the unit and the config guide are in
<https://github.com/Ju571nK/lodeline/blob/main/docs/install-proxy.md>.
