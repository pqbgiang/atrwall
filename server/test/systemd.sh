#!/usr/bin/env bash
# Applies to THIS machine. For throwaway CI servers only.
set -euo pipefail
[ "${CI:-}" = true ] || { echo "Only for CI"; exit 1; }
cd "$(dirname "$0")/.."
tool=/usr/local/sbin/atrwall-server
step() { echo "== $*"; }
active() { nft list table inet atrwall >/dev/null 2>&1; }
fails() { if "$@"; then echo "should have failed: $*"; exit 1; fi; }
ssh_setting() { sshd -T | grep -i "^$1 " | cut -d' ' -f2; }

mkdir -p /run/sshd /etc/atrwall
systemctl start ssh
echo '{"inbound": [{"port": 443, "from": ["any"]}]}' >/etc/atrwall/server.json
password_before=$(ssh_setting passwordauthentication)
ptrace_before=$(sysctl -n kernel.yama.ptrace_scope)
sysctl -qw kernel.dmesg_restrict=0

step "refuses when nobody could log in"
find /home -name authorized_keys -delete
fails ./atrwall-server apply
fails active

useradd -m keyholder && mkdir -p /home/keyholder/.ssh
echo "ssh-ed25519 AAAA test" >/home/keyholder/.ssh/authorized_keys

step "undoes itself when nobody confirms"
./atrwall-server apply --minutes 1
active
[ "$(ssh_setting passwordauthentication)" = no ] && [ "$(ssh_setting permitrootlogin)" = no ]
[ "$(sysctl -n kernel.dmesg_restrict)" = 1 ]
fails $tool apply
for _ in $(seq 30); do active || break; sleep 5; done
fails active
sleep 2
[ "$(ssh_setting passwordauthentication)" = "$password_before" ]
[ "$(sysctl -n kernel.dmesg_restrict)" = 0 ]
fails $tool confirm
fails systemctl is-enabled --quiet atrwall-server

step "survives a reboot once confirmed"
$tool apply && $tool confirm
fails systemctl is-active --quiet atrwall-rollback.timer
systemctl is-enabled --quiet atrwall-server
nft delete table inet atrwall
systemctl restart atrwall-server
active

step "a reboot before confirming returns to the confirmed settings"
echo '{"inbound": [{"port": 9999, "from": ["any"]}]}' >/etc/atrwall/server.json
$tool apply
nft list table inet atrwall | grep -q 9999
systemctl stop atrwall-rollback.timer
systemctl restart atrwall-server
nft list table inet atrwall | grep -q 443
fails grep -q 9999 /etc/atrwall/firewall.nft
systemctl is-enabled --quiet atrwall-server

step "a failure halfway leaves the confirmed settings"
sed -i.bak '/^Include/d' /etc/ssh/sshd_config
fails $tool apply
nft list table inet atrwall | grep -q 443
mv /etc/ssh/sshd_config.bak /etc/ssh/sshd_config
systemctl is-active --quiet ssh

step "undo removes everything"
$tool undo
fails active
[ "$(ssh_setting passwordauthentication)" = "$password_before" ]
[ "$(sysctl -n kernel.dmesg_restrict)" = 0 ] && [ "$(sysctl -n kernel.yama.ptrace_scope)" = "$ptrace_before" ]
[ ! -e /etc/ssh/sshd_config.d/00-atrwall.conf ] && [ ! -e /etc/systemd/system/atrwall-server.service ]
systemd-analyze verify ssh.service || true
echo "All passed"
