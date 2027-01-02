#!/usr/bin/env bash
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${SAFIX_HOST_CI:-} == disposable ]]
sudo apt-get install -y acl bubblewrap postgresql python3-psycopg2
sudo setfacl -m "u:$(id -u):rw" /dev/kvm
export SOURCE=$PWD
nix=$(command -v nix)
if [[ ${WITH_UPDATES:-} == yes ]]; then
    sudo apt-get install -y libfaketime
    controller=$("$nix" build --no-link --print-out-paths .#safix)/bin/.safix-wrapped
    source "$source_dir/sign.sh"
fi
work=$(mktemp -d)
cd "$work"
ssh-keygen -q -t ed25519 -N '' -f client
export CLIENT_PUBLIC=$work/client.pub
cat >config <<EOF
Host web
    HostName 127.0.0.1
    User root
    Port 2222
    IdentityFile $work/client
    IdentitiesOnly yes
    UserKnownHostsFile $work/known
    GlobalKnownHostsFile /dev/null
EOF
printf '#!/bin/sh\nexec /usr/bin/ssh -F "%s/config" "$@"\n' "$work" >ssh
chmod 700 ssh
export PATH=$work:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
"$nix" build --impure --file "$source_dir/rotation-generation.nix" --out-link vm
vm/bin/run-web-vm >console 2>&1 &
vm_pid=$!
cleanup() { kill "$vm_pid"; }
trap cleanup EXIT
remote() { ssh -o StrictHostKeyChecking=yes web "$@"; }
for _ in {1..75}; do
    if ssh -o ConnectTimeout=2 -o StrictHostKeyChecking=accept-new web true 2>/dev/null; then break; fi
    sleep 2
done
remote test -x /run/current-system/sw/bin/safix
block() { remote touch /run/block-client; }
unblock() { remote rm /run/block-client; remote systemctl reset-failed; }
