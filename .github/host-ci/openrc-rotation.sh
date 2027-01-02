#!/bin/sh
set -eu
[ "$SAFIX_HOST_CI" = disposable ]
apk add --no-cache --repository https://dl-cdn.alpinelinux.org/alpine/v3.25/community \
    git su-exec busybox-suid busybox-openrc bubblewrap bash coreutils openssl jq
rc-service crond status || rc-service crond start
adduser -D alice
mkdir -m 700 /dev/shm/alice
chown alice /dev/shm/alice
su-exec alice env SAFIX_HOST_CI=disposable HOME=/home/alice XDG_RUNTIME_DIR=/dev/shm/alice sh -eu <<'USER'
cd "$HOME"
mkdir repo
cd repo
git init -q
git config user.name alice
git config user.email alice@example.invalid
age-keygen -o ../identity >/dev/null 2>&1
cat >safix.toml <<EOF
[project]
name = "daily"
revision = "1.0"
[users.alice]
recipient = "$(age-keygen -y ../identity)"
[profiles.default]
TOKEN = { held_by = "alice" }
EOF
git add safix.toml
git commit -qm declare
export SAFIX_AGE_KEY_FILE=$HOME/identity
. /tmp/rotation-pair.sh
cat >../notify <<'EOF'
#!/bin/sh
cat > /home/alice/outcome
exit 1
EOF
chmod 700 ../notify
safix host setup alice --user --generate-key --yes --rotate "$PWD"
safix host status --user
safix host remove --user --yes
echo '0 0 * * * true' | crontab -
safix host setup alice --user --yes --rotate "$PWD" --notify '["/home/alice/notify"]'
safix host status --user
crontab -l >../before
grep -F '17 3 * * * ' ../before
before=$(git rev-parse HEAD)
# Let crond dispatch the registered command at the next minute boundary.
awk '/# safix: daily rotation$/ { $1="*"; $2="*" } { print }' ../before | crontab -
if safix host status --user; then exit 1; fi
timeout 85 sh -c 'until test -s "$HOME/outcome"; do sleep 1; done'
grep -F '"state":"failed"' ../outcome
grep -F '"name":"broken"' ../outcome
grep -F '"name":"good"' ../outcome
test "$(git rev-parse HEAD)" != "$before"
git ls-files --error-unmatch ':(glob)**/good.stamps'
safix rotate --due --dry-run --json | jq -e '[.upcoming[].name] == ["good"] and [.due[].name] == ["broken"]'
if git ls-files --error-unmatch ':(glob)**/broken.stamps' 2>/dev/null; then exit 1; fi
safix get alice good | grep -qE '^[[:xdigit:]]+$'
crontab ../before
safix host remove --user --yes
test "$(crontab -l)" = '0 0 * * * true'
USER
