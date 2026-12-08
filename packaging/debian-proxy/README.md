# Debian maintainer-script skeletons (lodeline-proxy)

Referenced by `maintainer-scripts` in `[package.metadata.deb]`
(`crates/lodeline-proxy/Cargo.toml`). cargo-deb substitutes the `#DEBHELPER#`
token in each with the systemd integration snippet derived from
`[package.metadata.deb.systemd-units]` (daemon-reload on install; stop on
remove; **no** enable/start). The proxy package never loads an SELinux module:
the SELinux proxy domain belongs to the rpm path (`packaging/selinux/`), and Debian
and Ubuntu do not use SELinux.

Keep the literal string `#DEBHELPER#` out of comments in these files.
