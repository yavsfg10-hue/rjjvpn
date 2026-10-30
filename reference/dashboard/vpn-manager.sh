#!/usr/bin/env bash
set -euo pipefail
umask 077

DIR=/etc/amnezia/amneziawg
ROOT=/root/vpn-clients
META="$ROOT/.managed"
SERVER="$DIR/awg0.conf"
LOCK=/run/vpn-manager.lock

mkdir -p "$ROOT" "$META"
chmod 700 "$ROOT" "$META"

exec 9>"$LOCK"
flock -x 9

NAME="${2:-}"

valid_name() {
  [[ "$NAME" =~ ^[A-Za-z][A-Za-z0-9_-]{0,31}$ ]]
}

need_server() {
  test -f "$SERVER"
  awg show awg0 public-key >/dev/null
}

# A pending deletion must be resolved before changing clients.
case "${1:-}" in
  create|remove|remove-safe)
    /usr/bin/python3 /root/rjjvpn-dashboard/app/safe_delete_cli.py --check || exit 1
    /usr/bin/python3 /root/rjjvpn-dashboard/app/pause_cli.py --check || exit 1
    ;;
esac

case "${1:-}" in
recover-deletion)
  /usr/bin/python3 /root/rjjvpn-dashboard/app/pause_cli.py --check || exit 1
  /usr/bin/python3 /root/rjjvpn-dashboard/app/safe_delete_cli.py --recover
  ;;
remove-safe)
  valid_name || exit 1
  /usr/bin/python3 /root/rjjvpn-dashboard/app/safe_delete_cli.py --delete "$NAME"
  ;;
create)
  valid_name || {
    echo "Имя: латиница, цифры, _ или -, начиная с буквы"
    exit 1
  }
  need_server

  FILE="$ROOT/$NAME.conf"
  PNG="$ROOT/$NAME.png"

  if [[ -e "$FILE" || -e "$META/$NAME.pub" ]]; then
    echo "Пользователь уже существует"
    exit 1
  fi

  if [[ -e "$DIR/$NAME.conf" ]]; then
    echo "Такое имя уже используется в старых профилях"
    exit 1
  fi

  # Собираем занятые IP, включая действующих клиентов.
  USED="$(
    {
      awg show awg0 allowed-ips | grep -oE '10\.99\.0\.[0-9]+/32' || true
      grep -hE '^Address[[:space:]]*=' \
        "$ROOT"/*.conf "$DIR"/*.conf 2>/dev/null \
        | grep -oE '10\.99\.0\.[0-9]+/32' || true
    } | sort -u
  )"

  IP=""
  for N in $(seq 4 254); do
    CANDIDATE="10.99.0.$N/32"
    if ! grep -Fxq "$CANDIDATE" <<< "$USED"; then
      IP="10.99.0.$N"
      break
    fi
  done

  [[ -n "$IP" ]] || {
    echo "Свободные IP закончились"
    exit 1
  }

  PRIV=$(awg genkey)
  PUB=$(printf '%s\n' "$PRIV" | awg pubkey)
  SERVER_PUB=$(awg show awg0 public-key)

  PARAMS=$(awk '
    /^\[Peer\]/ {exit}
    /^(Jc|Jmin|Jmax|S1|S2|H1|H2|H3|H4) =/ {print}
  ' "$SERVER")

  [[ $(printf '%s\n' "$PARAMS" | wc -l) -eq 9 ]] || {
    echo "Не удалось прочитать параметры обфускации"
    exit 1
  }

  TMP=$(mktemp -d "$ROOT/.new.XXXXXX")
  trap 'rm -rf "$TMP"' EXIT

  cat > "$TMP/client.conf" <<EOF
[Interface]
PrivateKey = $PRIV
Address = $IP/32
DNS = 1.1.1.1
MTU = 1380
$PARAMS

[Peer]
PublicKey = $SERVER_PUB
Endpoint = 203.0.113.10:51822
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF

  qrencode -o "$TMP/client.png" < "$TMP/client.conf"

  # Сначала сохраняем резервную копию сервера.
  cp -p "$SERVER" "$SERVER.backup.$(date +%Y%m%d-%H%M%S%N)"

  # Добавляем peer в работающий интерфейс.
  awg set awg0 peer "$PUB" allowed-ips "$IP/32"

  # Сохраняем peer для последующего запуска.
  cat >> "$SERVER" <<EOF

# VPNMANAGER:$NAME
[Peer]
PublicKey = $PUB
AllowedIPs = $IP/32
EOF

  install -m 600 "$TMP/client.conf" "$FILE"
  install -m 600 "$TMP/client.png" "$PNG"
  printf '%s\n' "$PUB" > "$META/$NAME.pub"
  printf '%s\n' "$IP" > "$META/$NAME.ip"
  chmod 600 "$META/$NAME.pub" "$META/$NAME.ip"

  echo "Создан: $NAME"
  echo "Адрес: $IP"
  echo "Конфигурация: $FILE"
  echo "QR: $PNG"
  ;;

remove)
  valid_name || exit 1
  need_server

  PUBFILE="$META/$NAME.pub"
  IPFILE="$META/$NAME.ip"

  [[ -f "$PUBFILE" && -f "$IPFILE" ]] || {
    echo "Нет такого управляемого клиента"
    exit 1
  }

  PUB=$(cat "$PUBFILE")
  IP=$(cat "$IPFILE")

  grep -Fxq "# VPNMANAGER:$NAME" "$SERVER" || {
    echo "Маркер клиента отсутствует. Удаление остановлено."
    exit 1
  }

  [[ "$IP" =~ ^10\.99\.0\.([0-9]+)$ ]] || exit 1

  read -r CONFIRM
  [[ "$CONFIRM" == YES ]] || {
    echo "Удаление отменено"
    exit 1
  }

  # Удаляем только точный блок управляемого клиента.
  python3 - "$SERVER" "$NAME" "$PUB" "$IP" <<'PY'
import sys, pathlib
path = pathlib.Path(sys.argv[1])
name, pub, ip = sys.argv[2:]
text = path.read_text()
block = (
    f"\n# VPNMANAGER:{name}\n"
    f"[Peer]\nPublicKey = {pub}\n"
    f"AllowedIPs = {ip}/32\n"
)
if text.count(block) != 1:
    raise SystemExit("Блок пользователя неоднозначен. Отмена.")
backup = path.with_name(path.name + ".backup.remove")
backup.write_bytes(path.read_bytes())
backup.chmod(0o600)
path.write_text(text.replace(block, '', 1))
PY

  awg set awg0 peer "$PUB" remove

  rm -f "$ROOT/$NAME.conf" "$ROOT/$NAME.png" \
    "$PUBFILE" "$IPFILE"

  echo "Удалён: $NAME"
  ;;

list)
  shopt -s nullglob
  for F in "$META"/*.ip; do
    echo "$(basename "$F" .ip) | $(cat "$F")"
  done
  ;;

*)
  echo "Команды: create ИМЯ | remove ИМЯ | list"
  exit 1
  ;;
esac
