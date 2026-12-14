
#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$DIST"
: > "$TMP/all.txt"

while IFS= read -r url; do
  [[ -z "$url" || "$url" == \#* ]] && continue

  echo "Загрузка: $url"
  data="$(curl -fsSL --max-time 40 "$url" 2>/dev/null || true)"
  [[ -z "$data" ]] && continue

  if ! grep -Eq '^(vmess|vless|trojan|ss)://' <<< "$data"; then
    decoded="$(printf '%s' "$data" | base64 -d 2>/dev/null || true)"
    [[ -n "$decoded" ]] && data="$decoded"
  fi

  grep -E '^(vmess|vless|trojan|ss)://' <<< "$data" >> "$TMP/all.txt" || true
done < "$ROOT/sources.txt"

sort -u "$TMP/all.txt" > "$TMP/clean.txt"
cp "$TMP/clean.txt" "$TMP/all.txt"

make_sub() {
  local name="$1"
  shift
  grep -Ei "$*" "$TMP/all.txt" | base64 -w 0 > "$DIST/$name.txt" || true
  echo >> "$DIST/$name.txt"
}

make_sub "all" '.'
make_sub "standard" '^(vmess|vless|trojan|ss)://'
make_sub "auto" '.'
make_sub "auto-bs" 'reality|sni|servername|cdn|cloudflare|warp'
make_sub "bs-01" 'reality|sni|servername'
make_sub "bs-02" 'cdn|cloudflare'
make_sub "bs-03" 'warp'
make_sub "bs-04" 'reality'
make_sub "bs-05" 'sni'
make_sub "usa-01" '🇺🇸|USA|United States|US'
make_sub "ger-02" '🇩🇪|Germany|Deutschland|GER'
make_sub "pol-03" '🇵🇱|Poland|POL'
make_sub "fin-04" '🇫🇮|Finland|FIN'
make_sub "uk-05" '🇬🇧|United Kingdom|UK|Britain'

make_sub "bs" 'reality|sni|servername|cdn|cloudflare|warp'

echo "Готово. Найдено конфигов: $(wc -l < "$TMP/all.txt")"
