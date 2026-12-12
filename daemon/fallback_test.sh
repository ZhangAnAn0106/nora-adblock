#!/bin/sh
# Fallback test for adblock.sh update-rules (v1.0.7, v1.0.11 起只剩自建两源).
#
# 1.0.6 used raw.githubusercontent.com as the primary source and it failed
# on the real device (both self-built raw URLs came back 0 lines:
# domestic direct connections to GitHub raw time out). 1.0.7 switched the
# self-built sources to jsDelivr and keeps raw as a fallback: when the
# primary download fails or parses to 0 lines, update-rules rewrites the
# jsDelivr URL to raw and retries; only when both fail does the source
# count as failed. 1.0.11 removed anti-AD: blocking rules are self-built
# only, so the shipped sources are just the two jsDelivr lines.
# 1.0.13 added wildcards: "*" lines are parsed into block_wildcard.txt /
# allow_wildcard.txt (glob matched by the daemon); the plain counts are
# unchanged by them. 2026-12-03 anti-AD was merged INTO the self-built
# blacklist, so the block count is now ~120801, not ~13315.
#
# Asserted here, against the REAL adblock.sh (DATA repointed at a temp
# dir, same technique as set_flow_stub_test.sh):
#   1. fallback_url conversion: jsDelivr gh URLs map to raw URLs
#      (including nested paths and non-main branches); non-jsDelivr
#      URLs (raw itself, http, other hosts) map to empty (no fallback).
#   2. A real update-rules run against the shipped 2 sources succeeds
#      end to end (needs network): ok, block merged ~= 121020
#      (self-built blacklist incl. merged anti-AD + hg1 2026-12-03 sync),
#      allow 449 or 450 (jsDelivr cache may lag the whitelist by a few
#      minutes), wild_block 90..127 (90 = pre-Kuner-wildcard cache,
#      127 = fresh), wild_allow 8, every source recorded via=primary.
#   3. All-bad sources fail and the old lists keep their md5.
#
# Run: sh daemon/fallback_test.sh   (exit 0 = pass; exit 0 with SKIP
# if the network is unreachable — the live-source checks cannot run
# offline, but the pure conversion checks in part 1 always run)
set -u
SRC_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ADB="$SRC_DIR/../module/adblock.sh"
MODSRC="$SRC_DIR/../module"
[ -f "$ADB" ] || { echo "FAIL: adblock.sh not found at $ADB"; exit 1; }

fail=0
check() { # check <label> <got> <want>
  if [ "$2" = "$3" ]; then
    echo "ok: $1"
  else
    echo "FAIL: $1: got [$2], want [$3]"
    fail=1
  fi
}

# --- part 1: fallback_url conversion (no network) ---
# Extract the function from the real adblock.sh and eval it, so the test
# pins the shipped implementation instead of a copy of the sed.
FUN=$(sed -n '/^  fallback_url() {$/,/^  }/p' "$ADB")
[ -n "$FUN" ] || { echo "FAIL: fallback_url not found in adblock.sh"; exit 1; }
eval "$FUN"
check "jsDelivr blacklist -> raw" \
  "$(fallback_url 'https://cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-rules@main/blacklist.txt')" \
  "https://raw.githubusercontent.com/ZhangAnAn0106/ad-dns-rules/main/blacklist.txt"
check "jsDelivr whitelist -> raw" \
  "$(fallback_url 'https://cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-rules@main/whitelist.txt')" \
  "https://raw.githubusercontent.com/ZhangAnAn0106/ad-dns-rules/main/whitelist.txt"
check "jsDelivr nested path -> raw" \
  "$(fallback_url 'https://cdn.jsdelivr.net/gh/someone/some-repo@dev/dir/file.txt')" \
  "https://raw.githubusercontent.com/someone/some-repo/dev/dir/file.txt"
check "non-jsDelivr https has no fallback" \
  "$(fallback_url 'https://example.com/list.txt')" ""
check "raw itself has no fallback" \
  "$(fallback_url 'https://raw.githubusercontent.com/ZhangAnAn0106/ad-dns-rules/main/blacklist.txt')" ""
check "http has no fallback" \
  "$(fallback_url 'http://cdn.jsdelivr.net/gh/a/b@main/c.txt')" ""
check "other CDN host has no fallback" \
  "$(fallback_url 'https://cdn.statically.io/gh/a/b/main/c.txt')" ""

# --- part 2+3: live update-rules (needs network) ---
if ! curl -fsSL --max-time 10 https://cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-rules@main/blacklist.txt -o /dev/null 2>/dev/null \
   && ! wget -q -T 10 -O /dev/null https://cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-rules@main/blacklist.txt 2>/dev/null; then
  echo "SKIP: live-source checks need network (conversion checks above: $([ "$fail" = 0 ] && echo pass || echo FAIL))"
  exit "$fail"
fi

TMP=$(mktemp -d)
MOD="$TMP/mod"
DATA="$TMP/data"
mkdir -p "$MOD/data" "$DATA"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT INT TERM
cp "$MODSRC/data/rule_sources.txt" "$MOD/data/rule_sources.txt"
cp "$MODSRC/data/blocklist.txt" "$MOD/data/blocklist.txt"
cp "$MODSRC/data/whitelist.txt" "$MOD/data/whitelist.txt"
cp "$MODSRC/data/config" "$DATA/config"
cp "$MODSRC/data/user_blocklist.txt" "$DATA/user_blocklist.txt" 2>/dev/null || : > "$DATA/user_blocklist.txt"
cp "$MODSRC/data/user_whitelist.txt" "$DATA/user_whitelist.txt" 2>/dev/null || : > "$DATA/user_whitelist.txt"
cp "$MODSRC/data/blocklist.txt" "$DATA/blocklist.txt"
cp "$MODSRC/data/whitelist.txt" "$DATA/whitelist.txt"
cp "$MODSRC/data/rule_sources.txt" "$DATA/rule_sources.txt"
sed "s|^DATA=.*|DATA=$DATA|" "$ADB" > "$MOD/adblock.sh"

# purge jsDelivr first so a just-pushed change is not hidden by its cache.
# NOTE: purge is a plain GET; "-X PURGE" returns 400 (learned 2026-12-03).
curl -fsSL --max-time 10 "https://purge.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-rules@main/blacklist.txt" >/dev/null 2>&1
curl -fsSL --max-time 10 "https://purge.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-rules@main/whitelist.txt" >/dev/null 2>&1

OUT=$(sh "$MOD/adblock.sh" update-rules 2>&1)
echo "update-rules: $OUT"
case "$OUT" in
  ok\ block=*) ;;
  *) echo "FAIL: update-rules did not return ok"; fail=1 ;;
esac
BLOCK_N=$(grep -c -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$DATA/blocklist.txt" 2>/dev/null | tr -d ' ')
ALLOW_N=$(grep -c -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$DATA/whitelist.txt" 2>/dev/null | tr -d ' ')
WILD_BLOCK_N=$(grep -c -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$DATA/block_wildcard.txt" 2>/dev/null | tr -d ' ')
WILD_ALLOW_N=$(grep -c -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$DATA/allow_wildcard.txt" 2>/dev/null | tr -d ' ')
echo "merged: block=$BLOCK_N allow=$ALLOW_N wild_block=$WILD_BLOCK_N wild_allow=$WILD_ALLOW_N"
# block 必须是自建黑名单的量级 (~121020, 含合并进来的 anti-AD 与 hg1
# 2026-12-03 同步；自建规则会长, 给宽区间);
# allow 449 (jsDelivr 仍在用白名单旧缓存) 或 450。
if [ "$BLOCK_N" -lt 120500 ] || [ "$BLOCK_N" -gt 122000 ]; then
  echo "FAIL: block=$BLOCK_N, want ~121020 (self-built incl. merged anti-AD + hg1 sync)"; fail=1
fi
if [ "$ALLOW_N" != "449" ] && [ "$ALLOW_N" != "450" ]; then
  echo "FAIL: allow=$ALLOW_N, want 449 or 450"; fail=1
fi
# wild_block 90 = jsDelivr 仍在用合 Kuner 通配符之前的黑名单缓存, 127 = 最新。
if [ "$WILD_BLOCK_N" -lt 85 ] || [ "$WILD_BLOCK_N" -gt 135 ]; then
  echo "FAIL: wild_block=$WILD_BLOCK_N, want 90..127"; fail=1
fi
[ "$WILD_ALLOW_N" = "8" ] || { echo "FAIL: wild_allow=$WILD_ALLOW_N, want 8"; fail=1; }
grep -q "cloud_block_wild=$WILD_BLOCK_N" "$DATA/cloud_status.txt" || { echo "FAIL: cloud_block_wild not in status"; fail=1; }
grep -q "cloud_allow_wild=$WILD_ALLOW_N" "$DATA/cloud_status.txt" || { echo "FAIL: cloud_allow_wild not in status"; fail=1; }
grep -q "src_1_wild=" "$DATA/cloud_status.txt" || { echo "FAIL: src_1_wild not in status"; fail=1; }
grep -q "src_2_wild=" "$DATA/cloud_status.txt" || { echo "FAIL: src_2_wild not in status"; fail=1; }
grep -q "^\*snssdk\*$" "$DATA/block_wildcard.txt" || { echo "FAIL: *snssdk* not in block_wildcard.txt"; fail=1; }
grep -q "^\*m\*\.360buyimg\.com$" "$DATA/allow_wildcard.txt" || { echo "FAIL: *m*.360buyimg.com not in allow_wildcard.txt"; fail=1; }
grep -q "src_1_status=ok" "$DATA/cloud_status.txt" || { echo "FAIL: src_1 not ok"; fail=1; }
grep -q "src_2_status=ok" "$DATA/cloud_status.txt" || { echo "FAIL: src_2 not ok"; fail=1; }
grep -q "src_1_via=primary" "$DATA/cloud_status.txt" || { echo "FAIL: src_1 via not primary"; fail=1; }
grep -q "src_2_via=primary" "$DATA/cloud_status.txt" || { echo "FAIL: src_2 via not primary"; fail=1; }
grep -q "src_1_fallback_url=https://raw.githubusercontent.com/ZhangAnAn0106/ad-dns-rules/main/blacklist.txt" "$DATA/cloud_status.txt" || { echo "FAIL: src_1 fallback_url not recorded"; fail=1; }
grep -q "src_2_fallback_url=https://raw.githubusercontent.com/ZhangAnAn0106/ad-dns-rules/main/whitelist.txt" "$DATA/cloud_status.txt" || { echo "FAIL: src_2 fallback_url not recorded"; fail=1; }

# --- part 3: all-bad sources keep the old files byte-for-byte ---
B_MD5=$(md5sum "$DATA/blocklist.txt" | cut -d' ' -f1)
W_MD5=$(md5sum "$DATA/whitelist.txt" | cut -d' ' -f1)
printf 'block https://invalid.example.invalid/nope.txt\nallow https://invalid.example.invalid/nope2.txt\n' > "$DATA/rule_sources.txt"
OUT2=$(sh "$MOD/adblock.sh" update-rules 2>&1)
echo "all-bad update-rules: $OUT2"
case "$OUT2" in
  error:*) ;;
  *) echo "FAIL: all-bad update-rules must fail"; fail=1 ;;
esac
[ "$(md5sum "$DATA/blocklist.txt" | cut -d' ' -f1)" = "$B_MD5" ] || { echo "FAIL: blocklist changed on failed update"; fail=1; }
[ "$(md5sum "$DATA/whitelist.txt" | cut -d' ' -f1)" = "$W_MD5" ] || { echo "FAIL: whitelist changed on failed update"; fail=1; }

# --- part 4: the fallback path itself, with curl faked to fail for
# jsDelivr only (a test double: real network, real raw fallback). ---
if command -v curl >/dev/null 2>&1; then
  FBin="$TMP/fakebin"
  mkdir -p "$FBin"
  REALCURL=$(command -v curl)
  cat > "$FBin/curl" <<EOF
#!/bin/sh
# fake curl: fail fast for cdn.jsdelivr.net, delegate everything else.
for a in "\$@"; do
  case "\$a" in *cdn.jsdelivr.net*) exit 22 ;; esac
done
exec "$REALCURL" "\$@"
EOF
  chmod +x "$FBin/curl"
  # fresh empty lists + the shipped (jsDelivr) sources again (part 3 broke them)
  cp "$MODSRC/data/blocklist.txt" "$DATA/blocklist.txt"
  cp "$MODSRC/data/whitelist.txt" "$DATA/whitelist.txt"
  cp "$MODSRC/data/rule_sources.txt" "$DATA/rule_sources.txt"
  rm -f "$DATA/cloud_status.txt"
  OUT4=$(PATH="$FBin:$PATH" sh "$MOD/adblock.sh" update-rules 2>&1)
  echo "fallback update-rules: $OUT4"
  case "$OUT4" in
    ok\ block=*) ;;
    *) echo "FAIL: fallback update-rules did not return ok"; fail=1 ;;
  esac
  grep -q "src_1_via=fallback" "$DATA/cloud_status.txt" || { echo "FAIL: src_1 via not fallback"; fail=1; }
  grep -q "src_2_via=fallback" "$DATA/cloud_status.txt" || { echo "FAIL: src_2 via not fallback"; fail=1; }
  grep -q "src_1_fallback_url=https://raw.githubusercontent.com/ZhangAnAn0106/ad-dns-rules/main/blacklist.txt" "$DATA/cloud_status.txt" || { echo "FAIL: src_1 fallback_url not recorded"; fail=1; }
  BLOCK4=$(grep -c -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$DATA/blocklist.txt" 2>/dev/null | tr -d ' ')
  ALLOW4=$(grep -c -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$DATA/whitelist.txt" 2>/dev/null | tr -d ' ')
  WILD_BLOCK4=$(grep -c -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$DATA/block_wildcard.txt" 2>/dev/null | tr -d ' ')
  WILD_ALLOW4=$(grep -c -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$DATA/allow_wildcard.txt" 2>/dev/null | tr -d ' ')
  echo "fallback merged: block=$BLOCK4 allow=$ALLOW4 wild_block=$WILD_BLOCK4 wild_allow=$WILD_ALLOW4"
  if [ "$BLOCK4" -lt 120500 ] || [ "$BLOCK4" -gt 122000 ]; then
    echo "FAIL: fallback block=$BLOCK4, want ~121020 (self-built incl. merged anti-AD + hg1 sync)"; fail=1
  fi
  # via fallback the whitelist comes from raw (fresh 577-line version).
  [ "$ALLOW4" = "450" ] || { echo "FAIL: fallback allow=$ALLOW4, want 450 (raw is fresh)"; fail=1; }
  [ "$WILD_BLOCK4" = "127" ] || { echo "FAIL: fallback wild_block=$WILD_BLOCK4, want 127 (raw is fresh)"; fail=1; }
  [ "$WILD_ALLOW4" = "8" ] || { echo "FAIL: fallback wild_allow=$WILD_ALLOW4, want 8 (raw is fresh)"; fail=1; }
  grep -q "^cdn.jsdelivr.net$" "$DATA/whitelist.txt" || { echo "FAIL: cdn.jsdelivr.net not in fallback whitelist"; fail=1; }
else
  echo "SKIP: part 4 needs curl for the fake-curl double"
fi

if [ "$fail" = 0 ]; then echo "PASS: fallback_test.sh"; else echo "FAIL: fallback_test.sh"; fi
exit "$fail"
