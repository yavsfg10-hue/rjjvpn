#!/bin/bash
# Add DNS-driven .ru/.xn--p1ai routes to the existing Moscow cascade.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
[[ $EUID -eq 0 ]] || { echo 'Run as root'; exit 1; }
ip -4 -o addr show dev awg0 | grep -q '172\.16\.17\.1/24' || {
    echo 'STOP: expected 172.16.17.1/24 on awg0'; exit 1;
}
systemctl is-active --quiet awg-quick@awg1 || { echo 'STOP: awg1 is not active'; exit 1; }
systemctl is-active --quiet awg-routing || { echo 'STOP: cascade routing is not active'; exit 1; }

apt-get update
apt-get install -y dnsmasq-base dnsutils ipset
dnsmasq --version | head -n 3
dnsmasq --version | grep -Eq '(^|[[:space:]])ipset([[:space:]]|$)' || { echo 'STOP: dnsmasq has no ipset support'; exit 1; }

task_backup="/root/ru-domains-backup-$(date +%Y%m%d-%H%M%S)"
install -d -m 700 "$task_backup"
for task_path in /etc/awg-ru-dns.conf /usr/local/sbin/awg-domain-routing /etc/systemd/system/awg-domain-routing.service /etc/systemd/system/awg-ru-dns.service; do
    if [[ -f "$task_path" ]]; then cp -a --parents "$task_path" "$task_backup/"; fi
done

cat > /usr/local/sbin/awg-domain-routing <<'ROUTES'
#!/bin/bash
set -euo pipefail
# Separate set: the weekly geographic-list refresh never clears this one.
ipset create ru_domains hash:ip family inet timeout 86400 maxelem 262144 -exist
iptables -t mangle -C PREROUTING -i awg0 -s 172.16.17.0/24 -m set --match-set ru_domains dst -j RETURN 2>/dev/null ||
    iptables -t mangle -I PREROUTING 1 -i awg0 -s 172.16.17.0/24 -m set --match-set ru_domains dst -j RETURN
ROUTES
chmod 700 /usr/local/sbin/awg-domain-routing

cat > /etc/awg-ru-dns.conf <<'DNS'
# Listen only on the private VPN address, not on the public interface.
listen-address=172.16.17.1
bind-dynamic
port=53
no-resolv
no-hosts
domain-needed
bogus-priv
# Bind upstream queries to the working Netherlands tunnel.
server=1.1.1.1@awg1
server=1.0.0.1@awg1
cache-size=4096
max-cache-ttl=300
max-ttl=300
# This cascade is IPv4-only.
filter-AAAA
ipset=/ru/xn--p1ai/ru_domains
DNS
chmod 644 /etc/awg-ru-dns.conf
dnsmasq --test --conf-file=/etc/awg-ru-dns.conf

cat > /etc/systemd/system/awg-domain-routing.service <<'UNIT'
[Unit]
Description=Domain exceptions for the AmneziaWG cascade
After=awg-routing.service
Requires=awg-routing.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/awg-domain-routing

[Install]
WantedBy=multi-user.target
UNIT

cat > /etc/systemd/system/awg-ru-dns.service <<'UNIT'
[Unit]
Description=DNS for AmneziaWG Russian domain routing
After=awg-domain-routing.service awg-quick@awg0.service awg-quick@awg1.service
Requires=awg-domain-routing.service awg-quick@awg0.service awg-quick@awg1.service

[Service]
Type=simple
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/etc/awg-ru-dns.conf --pid-file=
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT

if ufw status | grep -q '^Status: active'; then
    ufw allow in on awg0 from 172.16.17.0/24 to 172.16.17.1 port 53 proto udp
    ufw allow in on awg0 from 172.16.17.0/24 to 172.16.17.1 port 53 proto tcp
fi
systemctl daemon-reload
systemctl enable awg-domain-routing.service awg-ru-dns.service
systemctl restart awg-domain-routing.service
systemctl restart awg-ru-dns.service

# Fail before asking the user to switch their client DNS if the resolver fails.
task_dns_answers="$(dig @172.16.17.1 yandex.ru A +short +time=5 +tries=1)"
task_ipv4_answers="$(printf '%s\n' "$task_dns_answers" | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || true)"
[[ -n "$task_ipv4_answers" ]] || {
    echo 'STOP: DNS test failed. Leave client DNS unchanged.'
    journalctl -u awg-ru-dns -n 25 --no-pager
    exit 1
}
while read -r task_answer; do
    ipset test ru_domains "$task_answer"
done <<< "$task_ipv4_answers"
systemctl is-active awg-domain-routing.service awg-ru-dns.service
echo 'OK: DNS and .ru/.rf address collection are ready.'
echo 'Next: use ONLY DNS = 172.16.17.1 in each Moscow client profile.'
echo "Backup of pre-existing custom files: $task_backup"
