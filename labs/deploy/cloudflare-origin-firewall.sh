#!/usr/bin/env bash
# Khoa origin VPS: chi cho dai IP Cloudflare vao cong 80/443 (chong di vong qua WAF).
# Dung cho Cach B trong README. Chay voi sudo. Can ufw.
#
#   sudo bash cloudflare-origin-firewall.sh
#
# CANH BAO: script bat ufw va mac dinh chan incoming. No GIU cong SSH 22 de ban khong
# tu khoa minh. Neu SSH cua ban o cong khac, sua bien SSH_PORT ben duoi TRUOC khi chay.
set -euo pipefail
SSH_PORT="${SSH_PORT:-22}"

if ! command -v ufw >/dev/null 2>&1; then
  echo "Can cai ufw truoc: sudo apt-get install -y ufw" >&2
  exit 1
fi

echo "Giu SSH cong ${SSH_PORT}..."
ufw allow "${SSH_PORT}"/tcp

echo "Lay dai IP Cloudflare va cho phep 80/443..."
tmp="$(mktemp)"
curl -fsS https://www.cloudflare.com/ips-v4 >  "$tmp"
curl -fsS https://www.cloudflare.com/ips-v6 >> "$tmp"
if ! [ -s "$tmp" ]; then
  echo "Khong tai duoc danh sach IP Cloudflare. Dung lai de khong khoa nham." >&2
  exit 1
fi
while read -r ip; do
  [ -z "$ip" ] && continue
  ufw allow from "$ip" to any port 443 proto tcp
  ufw allow from "$ip" to any port 80  proto tcp
done < "$tmp"
rm -f "$tmp"

ufw default deny incoming
ufw default allow outgoing
ufw --force enable
echo "Xong. Origin chi nhan IP Cloudflare tren 80/443 (va SSH cong ${SSH_PORT})."
echo "Luu y: khi Cloudflare doi dai IP, chay lai script nay."
