#!/bin/sh
# Go parse-path test for adblock.sh update-rules (v1.0.15).
#
# Runs the same live update twice in fresh sandboxes:
#   A. with the new nora-adblockd binary present  -> Go parse-rules path
#   B. without the binary                         -> awk fallback path
# and asserts:
#   1. both return ok with identical counts (121020/450/127/8);
#   2. the merged DATA files are identical as SETS (sort -u diff);
#   3. run A really used Go: its blocklist is in first-seen order, NOT
#      sorted (the awk path always sorts). First-seen order is proven by
#      the first data line being the first rule of the source blacklist,
#      which is not the alphabetically smallest domain.
#   4. the fallback path (jsDelivr blocked, raw used) also works with
#      the binary present and yields the same counts.
#
# Also prints both runs' wall time for the log (network dominates, so the
# gap here is small; the parse itself is ~110ms Go vs ~275ms gawk in the
# sandbox, and far bigger vs toybox awk on the phone).
#
# Run: sh daemon/parse_go_test.sh   (exit 0 = pass; SKIP if no network
# or no Go toolchain)
set -u
SRC_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ADB="$SRC_DIR/../module/adblock.sh"
MODSRC="$SRC_DIR/../module"
[ -f "$ADB" ] || { echo "FAIL: adblock.sh not found at $ADB"; exit 1; }
command -v go >/dev/null 2>&1 || { echo "SKIP: no Go toolchain"; exit 0; }

fail=0
check() { # check <label> <got> <want>
  if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1: got [$2], want [$3]"; fail=1; fi
}

# network up?
if ! curl -fsSL --max-time 10 https://cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-rules@main/blacklist.txt -o /dev/null 2>/dev/null; then
  echo "SKIP: live-source checks need network"
  exit 0
fi

# build the binary (amd64, sandbox) from current source
BIN="$SRC_DIR/nora-adblockd.test"
if ! (cd "$SRC_DIR" && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$BIN" .); then
  echo "FAIL: go build failed"; exit 1
fi
grep -q "parse-rules" "$BIN" || { echo "FAIL: built binary lacks parse-rules"; fail=1; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP" "$BIN"' EXIT INT TERM

setup_sandbox() { # setup_sandbox <name> [with-bin]
  MOD="$TMP/$1/mod"; DATA="$TMP/$1/data"
  mkdir -p "$MOD/data" "$DATA"
  cp "$MODSRC/data/rule_sources.txt" "$MOD/data/rule_sources.txt"
  cp "$MODSRC/data/blocklist.txt" "$MOD/data/blocklist.txt"
  cp "$MODSRC/data/whitelist.txt" "$MOD/data/whitelist.txt"
  cp "$MODSRC/data/config" "$DATA/config"
  : > "$DATA/user_blocklist.txt"; : > "$DATA/user_whitelist.txt"
  cp "$MODSRC/data/blocklist.txt" "$DATA/blocklist.txt"
  cp "$MODSRC/data/whitelist.txt" "$DATA/whitelist.txt"
  cp "$MODSRC/data/rule_sources.txt" "$DATA/rule_sources.txt"
  sed "s|^DATA=.*|DATA=$DATA|" "$ADB" > "$MOD/adblock.sh"
  [ "$2" = "with-bin" ] && cp "$BIN" "$MOD/nora-adblockd"
  echo "$MOD $DATA"
}

run_update() { # run_update <mod>
  start=$(date +%s%N)
  OUT=$(sh "$1/adblock.sh" update-rules 2>&1)
  end=$(date +%s%N)
  echo "$OUT"
  echo "wall_ms=$(( (end - start) / 1000000 ))"
}

counts() { # counts <data>
  B=$(grep -c -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$1/blocklist.txt" 2>/dev/null | tr -d ' ')
  A=$(grep -c -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$1/whitelist.txt" 2>/dev/null | tr -d ' ')
  WB=$(grep -c -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$1/block_wildcard.txt" 2>/dev/null | tr -d ' ')
  WA=$(grep -c -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$1/allow_wildcard.txt" 2>/dev/null | tr -d ' ')
  echo "$B/$A/$WB/$WA"
}

# purge jsDelivr so both runs see the same fresh content
curl -fsSL --max-time 10 "https://purge.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-rules@main/blacklist.txt" >/dev/null 2>&1
curl -fsSL --max-time 10 "https://purge.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-rules@main/whitelist.txt" >/dev/null 2>&1

# --- run A: Go path ---
set -- $(setup_sandbox go with-bin); MOD_A=$1; DATA_A=$2
OUT_A=$(run_update "$MOD_A"); echo "Go-path update: $OUT_A"
C_A=$(counts "$DATA_A"); echo "Go-path merged: $C_A"
check "Go-path counts" "$C_A" "121020/450/127/8"
case "$OUT_A" in ok\ block=*) ;; *) echo "FAIL: Go-path update did not return ok"; fail=1 ;; esac

# --- run B: awk path ---
set -- $(setup_sandbox awk no-bin); MOD_B=$1; DATA_B=$2
OUT_B=$(run_update "$MOD_B"); echo "awk-path update: $OUT_B"
C_B=$(counts "$DATA_B"); echo "awk-path merged: $C_B"
check "awk-path counts" "$C_B" "121020/450/127/8"
case "$OUT_B" in ok\ block=*) ;; *) echo "FAIL: awk-path update did not return ok"; fail=1 ;; esac

# --- sets identical (POSIX sh: no process substitution, use temp files) ---
for f in blocklist.txt whitelist.txt block_wildcard.txt allow_wildcard.txt; do
  grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$DATA_A/$f" | sort -u > "$TMP/set_a.txt"
  grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$DATA_B/$f" | sort -u > "$TMP/set_b.txt"
  if diff "$TMP/set_a.txt" "$TMP/set_b.txt" >/dev/null; then
    echo "ok: $f sets identical (Go vs awk)"
  else
    echo "FAIL: $f sets differ (Go vs awk)"; fail=1
  fi
done

# --- run A really used Go: first-seen order, not sorted ---
FIRST_A=$(grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$DATA_A/blocklist.txt" | head -n 1)
FIRST_B=$(grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$DATA_B/blocklist.txt" | head -n 1)
echo "Go-path first data line: $FIRST_A"
echo "awk-path first data line: $FIRST_B"
# The awk path sorts: its first line is the alphabetically smallest domain.
SORTED_FIRST=$(grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$DATA_B/blocklist.txt" | sort | head -n 1)
check "awk-path first line is the sorted minimum" "$FIRST_B" "$SORTED_FIRST"
if [ "$FIRST_A" = "$FIRST_B" ]; then
  echo "FAIL: Go-path blocklist looks sorted (Go parse may not have run)"; fail=1
else
  echo "ok: Go-path blocklist is not sorted (first-seen order)"
fi
# The Go first line must be the first rule of the source blacklist.
SRC_FIRST=$(grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' -e '^[[:space:]]*!' "$SRC_DIR/../../ad-dns-rules-clean/blacklist.txt" 2>/dev/null | head -n 1)
if [ -n "$SRC_FIRST" ]; then
  # source lines carry AdGuard syntax (||x^); the parsed domain is the
  # line stripped of || and ^ (first line of the source is a plain rule).
  SRC_DOMAIN=$(printf '%s' "$SRC_FIRST" | sed -e 's/^||//' -e 's/\^.*$//')
  check "Go-path first line = first source rule" "$FIRST_A" "$SRC_DOMAIN"
fi

# --- run C: fallback (jsDelivr blocked) with binary present ---
if command -v curl >/dev/null 2>&1; then
  FBin="$TMP/fakebin"; mkdir -p "$FBin"
  REALCURL=$(command -v curl)
  cat > "$FBin/curl" <<EOF
#!/bin/sh
for a in "\$@"; do
  case "\$a" in *cdn.jsdelivr.net*) exit 22 ;; esac
done
exec "$REALCURL" "\$@"
EOF
  chmod +x "$FBin/curl"
  set -- $(setup_sandbox fb with-bin); MOD_C=$1; DATA_C=$2
  OUT_C=$(PATH="$FBin:$PATH" sh "$MOD_C/adblock.sh" update-rules 2>&1)
  echo "Go-path fallback update: $OUT_C"
  C_C=$(counts "$DATA_C"); echo "Go-path fallback merged: $C_C"
  check "Go-path fallback counts" "$C_C" "121020/450/127/8"
  grep -q "src_1_via=fallback" "$DATA_C/cloud_status.txt" || { echo "FAIL: src_1 via not fallback"; fail=1; }
  grep -q "src_2_via=fallback" "$DATA_C/cloud_status.txt" || { echo "FAIL: src_2 via not fallback"; fail=1; }
fi

[ "$fail" = 0 ] && echo "PASS: parse_go_test.sh" || echo "FAIL: parse_go_test.sh"
exit "$fail"
