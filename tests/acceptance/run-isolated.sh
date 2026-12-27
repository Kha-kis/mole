#!/bin/bash
# Run only from an authorized non-production test boundary. Writes are tmpfs-only.
set -euo pipefail
trap 'printf "QA bootstrap failed at line %s (code %s)\n" "$LINENO" "$?" >&2' ERR
qa=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)

if [[ ${1:-} == --inner ]]; then
    # The private OS skeleton must be readable by the mapped unprivileged
    # observer and qBittorrent users. Secret inputs have their own private modes.
    umask 022
    if [[ $$ != 1 || $(cat /proc/self/cgroup) != 0::/ ]]; then
        printf 'Refusing to stage fixtures without private pid and cgroup roots\n' >&2
        exit 2
    fi
    shift
    for ns in net mnt pid user cgroup; do
        [[ $(readlink "/proc/self/ns/$ns") != "$1" ]]
        shift
    done
    [[ $(ip -br link | awk '{print $1}') == lo ]]
    [[ -z $(ip -4 route show table all) && -z $(ip -6 route show table all) ]]
    mount -t tmpfs -o size=256m,mode=0700,nodev,nosuid tmpfs /tmp
    [[ $(stat -f -c %T /tmp) == tmpfs ]]
    root=/tmp/mole-test-root
    mkdir -p "$root"/{usr/local/bin,qa,proc,dev,sys/fs/cgroup,run/systemd/system,run/empty,run/netns,etc/systemd/system,etc/alternatives,var/lib,tmp,oldroot}
    chmod 1777 "$root/tmp"
    mount --bind "$root" "$root"
    if [[ ${1:-} != --live-named && ${1:-} != --live-soak ]]; then
        # requests initializes a TLS context at import, even for the
        # disconnected inventory test. No host-local trust or accounts.
        public=(/usr/share/ca-certificates/mozilla/*.crt)
        install -D -m 0644 "${public[0]}" "$root/etc/ssl/certs/ca-certificates.crt"
    fi
    if [[ ${1:-} != --kernel-only && ${1:-} != --live-named && ${1:-} != --live-soak ]]; then
        mkdir "$root/baseline"
        HOME=/tmp GIT_CONFIG_GLOBAL=/dev/null git -C "$qa" archive 01127a7395d7d8b435ada84015eedae5e2ecbac7 \
            | tar -x -C "$root/baseline"
        # The legacy provider tests need the optional SDK. Stage only Python
        # modules, never an operator's home, settings or credential cache.
        if [[ ! -f /usr/lib/python3/dist-packages/proton/api.py ]]; then
            version=$(python3 -I -B -c 'import sys; print("python%d.%d" % sys.version_info[:2])')
            lib=/usr/local/lib/$version/dist-packages/proton
            [[ -f $lib/api.py ]]
            install -d "$root$lib/srp"
            install -m 0644 "$lib"/*.py "$root$lib/"
            install -m 0644 "$lib"/srp/*.py "$root$lib/srp/"
        fi
        install -d "$root/etc/systemd/system/mole-qa-main.service.d"
        printf '[Service]\nTimeoutStartSec=270\n' > "$root/etc/systemd/system/mole-qa-main.service.d/offline.conf"
        touch "$root/run/check-unit-baseline"
    fi
    mkdir -p "$root/dev/pts" "$root/dev/shm"
    chmod 1777 "$root/dev/shm"
    for subtree in dev dev/shm run sys; do
        mount --bind "$root/$subtree" "$root/$subtree"
    done
    mount -t devpts -o newinstance,ptmxmode=0666,mode=0600,gid=0 devpts "$root/dev/pts"
    ln -s pts/ptmx "$root/dev/ptmx"
    for subtree in bin sbin lib lib64 libexec share; do
        mkdir "$root/usr/$subtree"
        mount --bind "/usr/$subtree" "$root/usr/$subtree"
        mount -o remount,bind,ro,nodev,nosuid "$root/usr/$subtree"
    done
    if [[ ${1:-} == --archive ]]; then
        [[ $2 =~ ^[0-9a-f]{40}$ ]]
        HOME=/tmp GIT_CONFIG_GLOBAL=/dev/null git -C "$qa" archive "$2" | tar -x -C "$root/qa"
        cmp "$0" "$root/qa/tests/acceptance/run-isolated.sh"
        mount --bind "$root/qa" "$root/qa"
    else
        mount --bind "$qa" "$root/qa"
    fi
    mount -o remount,bind,ro,nodev,nosuid "$root/qa"
    mount -t cgroup2 -o nosuid,nodev,noexec cgroup2 "$root/sys/fs/cgroup"
    for node in null zero random urandom; do
        touch "$root/dev/$node"
        mount --bind "/dev/$node" "$root/dev/$node"
    done
    ln -s /proc/self/fd "$root/dev/fd"
    touch "$root/dev/console"
    printf 'root:x:0:0:root:/root:/bin/bash\n' > "$root/etc/passwd"
    printf 'root:x:0:\n' > "$root/etc/group"
    printf 'passwd: files\ngroup: files\nhosts: files dns\n' > "$root/etc/nsswitch.conf"
    ln -s usr/bin "$root/bin"
    ln -s usr/sbin "$root/sbin"
    ln -s usr/lib "$root/lib"
    ln -s usr/lib64 "$root/lib64"
    for cmd in iptables iptables-save iptables-restore ip6tables ip6tables-save ip6tables-restore awk which; do
        dest=$(readlink -f "$(command -v "$cmd")")
        [[ $dest == /usr/bin/* || $dest == /usr/sbin/* ]]
        ln -s "$dest" "$root/etc/alternatives/$cmd"
    done
    install -m 0755 "$root/qa/tests/acceptance/fixture-launcher.sh" "$root/usr/local/bin/mole"
    install -m 0755 "$root/qa/tests/acceptance/fixture-launcher.sh" "$root/usr/local/bin/mole-fixture-validator"
    install -D -m 0644 "$root/qa/examples/systemd/mole-qbittorrent.py" "$root/usr/local/libexec/mole-qbittorrent.py"
    install -m 0644 "$root/qa"/examples/systemd/*.service "$root/etc/systemd/system/"
    install -m 0644 "$root/qa"/tests/acceptance/mole-qa* "$root/etc/systemd/system/"
    if [[ ${1:-} == --live-named || ${1:-} == --live-soak ]]; then
        # Root in this user namespace is the owner of the operator's private tmpfs.
        [[ $2 == /run/user/*/mole-named-live.* && -O $2 && ! -L $2 ]]
        [[ $(stat -f -c %T "$2") == tmpfs && $(stat -c %a "$2") == 700 ]]
        mkdir -p "$root/input" "$root/etc/ssl/certs"
        mount --bind "$2" "$root/input"
        mount -o remount,bind,ro,nodev,nosuid,noexec "$root/input"
        cp /etc/ssl/certs/ca-certificates.crt "$root/etc/ssl/certs/"
        install -m 0755 "$qa/tests/acceptance/live-named-launcher.sh" "$root/usr/local/bin/mole"
        install -m 0755 "$qa/tests/acceptance/live-named-launcher.sh" "$root/usr/local/bin/mole-live-validator"
        touch "$root/run/qa-named-live"
        if [[ $1 == --live-soak ]]; then
            install -d "$root/etc/systemd/system/mole-qa-main.service.d"
            install -m 0644 "$qa/tests/acceptance/live-soak.conf" \
                "$root/etc/systemd/system/mole-qa-main.service.d/deadline.conf"
            touch "$root/run/qa-live-soak"
        fi
    fi
    cp /usr/lib/os-release "$root/etc/os-release"
    systemd-id128 new > "$root/etc/machine-id"
    status=0
    unshare --pid --fork --kill-child --mount-proc="$root/proc" /bin/bash -ec '
        cd "$1"
        pivot_root . oldroot
        cd /
        umount -l /oldroot
        rmdir /oldroot
        [[ $$ == 1 && $(cat /proc/1/comm) == bash && $(cat /proc/self/cgroup) == 0::/ ]]
        exec env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C container=mole-qa \
            SYSTEMD_UNIT_PATH=/etc/systemd/system:/run/systemd/system \
            SYSTEMD_GENERATOR_PATH=/run/empty SYSTEMD_ENVIRONMENT_GENERATOR_PATH=/run/empty \
            /usr/lib/systemd/systemd --system --unit=mole-qa.target --log-target=console --show-status=no
    ' qa "$root" || status=$?
    if [[ -f "$root/run/qa-report.log" ]]; then
        tail -70 "$root/run/qa-report.log"
    fi
    if (( status != 0 )); then
        tail -30 "$root/dev/console"
        for output in "$root"/run/qa-mole-*.log; do
            if [[ -f $output ]]; then tail -38 "$output"; fi
        done
    fi
    exit "$status"
fi

if [[ ${1:-} == --scope ]]; then
    group=$(cat /proc/self/cgroup)
    base=0::/user.slice/user-"$(id -u)".slice/user@"$(id -u)".service
    if [[ $group != "$base"/*/"$2" && $group != "$base"/"$2" ]]; then
        printf 'Unexpected delegated cgroup: %s\n' "$group" >&2
        exit 2
    fi
    if [[ ! -w /sys/fs/cgroup${group#0::}/cgroup.procs ]]; then
        printf 'QA scope is not delegated to the operator\n' >&2
        exit 2
    fi
    ids=()
    for ns in net mnt pid user cgroup; do ids+=("$(readlink "/proc/self/ns/$ns")"); done
    exec sudo -n unshare --mount --propagation private --uts --ipc --net --pid --cgroup \
        --mount-proc --fork --kill-child --map-users="0:$(id -u):1" --map-groups="0:$(id -g):1" \
        --map-users=65533:165533:2 --map-groups=65533:165533:2 --setgid 0 --setuid 0 \
        /bin/bash "$0" --inner "${ids[@]}" "${3:-}" "${4:-}"
fi

[[ ${1:-} == --approved-local-tmpfs && $(id -u) != 0 ]]
scope="mole-isolation-qa-$$.scope"
case ${2:-} in
    '') [[ $# == 1 ]]; runtime=300 ;;
    --archive) [[ $# == 3 && $3 =~ ^[0-9a-f]{40}$ ]]; runtime=300 ;;
    --kernel-only) [[ $# == 2 ]]; runtime=165 ;;
    --live-named) [[ $# == 3 ]]; runtime=165 ;;
    --live-soak) [[ $# == 3 ]]; runtime=1320 ;;
    *) exit 2 ;;
esac
exec timeout --kill-after=5 "$runtime" systemd-run --user --scope --unit="$scope" --property=Delegate=yes \
    --property="RuntimeMaxSec=$runtime" \
    --property=MemoryMax=768M --property=TasksMax=128 /bin/bash "$0" --scope "$scope" "${2:-}" "${3:-}"
