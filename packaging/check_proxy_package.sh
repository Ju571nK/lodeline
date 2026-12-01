#!/bin/sh
# Check that a lodeline-proxy .rpm or .deb obeys the install rules before it is released:
# no live /etc/lodeline/proxy.yaml, a unit and an example config shipped, and maintainer scripts
# that never enable or start the service or load an SELinux module. It reads the package only;
# it needs no root and runs no binary.
#
#   check_proxy_package.sh PACKAGE.rpm|PACKAGE.deb
#   check_proxy_package.sh --listing FILE --scripts FILE    (the same checks on extracted text)
set -eu

fail() {
    echo "check_proxy_package: $1" >&2
    exit 1
}

check_text() {
    listing=$1 scripts=$2
    paths=$(awk '{ print $NF }' "$listing" | sed 's|^\./|/|')
    printf '%s\n' "$paths" | grep -qx '/usr/bin/lodeline-proxy' ||
        fail "no /usr/bin/lodeline-proxy binary in the package"
    printf '%s\n' "$paths" | grep -qE '/systemd/system/lodeline-proxy\.service$' ||
        fail "no lodeline-proxy.service unit in the package"
    printf '%s\n' "$paths" | grep -qx '/etc/lodeline/proxy.yaml.example' ||
        fail "no /etc/lodeline/proxy.yaml.example in the package"
    if printf '%s\n' "$paths" | grep -qx '/etc/lodeline/proxy.yaml'; then
        fail "the package ships a live /etc/lodeline/proxy.yaml"
    fi
    # update-state, unmask, was-enabled, daemon-reload and `systemctl preset` stay allowed. An rpm
    # `preset` follows the distribution default, which packages.yml checks on Rocky.
    if grep -Eq 'systemctl([[:space:]]+-[^[:space:]]+)*[[:space:]]+(enable|start)([[:space:]]|$)|deb-systemd-helper[[:space:]]+enable([[:space:]]|$)|deb-systemd-invoke[[:space:]]+(start|restart)([[:space:]]|$)' "$scripts"; then
        fail "package scripts enable or start the service"
    fi
    if grep -q 'semodule' "$scripts"; then
        fail "package scripts load an SELinux module"
    fi
}

if [ "$#" -eq 4 ] && [ "$1" = "--listing" ] && [ "$3" = "--scripts" ]; then
    [ -f "$2" ] && [ -f "$4" ] || fail "listing or scripts file is missing"
    check_text "$2" "$4"
    exit 0
fi

[ "$#" -eq 1 ] || fail "usage: check_proxy_package.sh PACKAGE.rpm|PACKAGE.deb"
package=$1
[ -f "$package" ] || fail "no such file: $package"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
case "$package" in
    *.rpm)
        command -v rpm >/dev/null 2>&1 || fail "rpm is not installed"
        rpm -qpl "$package" > "$work/listing"
        rpm -qp --scripts "$package" > "$work/scripts"
        ;;
    *.deb)
        command -v dpkg-deb >/dev/null 2>&1 || fail "dpkg-deb is not installed"
        dpkg-deb -c "$package" > "$work/listing"
        mkdir "$work/control"
        dpkg-deb -e "$package" "$work/control"
        : > "$work/scripts"
        for script in preinst postinst prerm postrm; do
            if [ -f "$work/control/$script" ]; then
                cat "$work/control/$script" >> "$work/scripts"
            fi
        done
        ;;
    *) fail "not an .rpm or .deb: $package" ;;
esac
check_text "$work/listing" "$work/scripts"
echo "check_proxy_package: ok: $package"
