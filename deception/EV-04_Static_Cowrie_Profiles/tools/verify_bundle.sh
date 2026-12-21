#!/usr/bin/env bash
# EV-04 static Cowrie profile bundle - read-only verifier.
# Recomputes every digest in bundle_manifest.json and checks the marker rules and invariants.
# Usage: bash tools/verify_bundle.sh
set -u
cd "$(dirname "$0")/.." || exit 2
MAN="$(pwd)/bundle_manifest.json"
fail=0
pass() { printf 'PASS  %s\n' "$1"; }
bad()  { printf 'FAIL  %s\n' "$1"; fail=$((fail+1)); }

[ -f "$MAN" ] || { echo "FAIL  manifest missing"; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "jq required"; exit 2; }

n=$(jq '.profiles | length' "$MAN")
for i in $(seq 0 $((n-1))); do
  pid=$(jq -r ".profiles[$i].profile_id" "$MAN")
  cnt=$(jq ".profiles[$i].file_count" "$MAN")
  ok=1
  while IFS=$'\t' read -r path want; do
    [ -z "$path" ] && continue
    full="profiles/$pid/$path"
    if [ ! -f "$full" ]; then bad "$pid missing file $path"; ok=0; continue; fi
    got=$(sha256sum "$full" | awk '{print $1}')
    if [ "$got" != "$want" ]; then bad "$pid digest mismatch $path"; ok=0; fi
  done < <(jq -r ".profiles[$i].files[] | \"\(.path)\t\(.sha256)\"" "$MAN")
  if [ "$ok" = 1 ]; then pass "$pid: $cnt file(s) match the manifest"; fi

  extra=$(cd "profiles/$pid" 2>/dev/null && find honeyfs -type f 2>/dev/null | sort | while read -r f; do
            jq -e --arg p "$f" ".profiles[$i].files[] | select(.path==\$p)" "$MAN" >/dev/null 2>&1 || echo "$f"; done)
  if [ -z "$extra" ]; then pass "$pid: no unlisted files"; else bad "$pid: unlisted files: $extra"; fi

  calc=$(cd "profiles/$pid" 2>/dev/null && find honeyfs -type f 2>/dev/null | sort | while read -r f; do
           printf '%s\0%s\n' "$f" "$(sha256sum "$f" | awk '{print $1}')"; done | sha256sum | awk '{print $1}')
  want=$(jq -r ".profiles[$i].design_bundle_digest" "$MAN" | sed 's/^sha256://')
  if [ "$calc" = "$want" ]; then pass "$pid: design bundle digest matches"; else bad "$pid: design bundle digest mismatch"; fi
done

check_present() { if [ -e "profiles/$1/honeyfs/$2" ]; then pass "$1: $2 present (expected)"; else bad "$1: $2 missing (expected present)"; fi; }
check_absent()  { if [ -e "profiles/$1/honeyfs/$2" ]; then bad "$1: $2 present (expected absent)"; else pass "$1: $2 absent (expected)"; fi; }
check_absent  cowrie-prof-base-v1 opt/staging
check_present cowrie-prof-med-v1  opt/staging/README.txt
check_absent  cowrie-prof-med-v1  opt/staging/backups/manifest.txt
check_present cowrie-prof-high-v1 opt/staging/README.txt
check_present cowrie-prof-high-v1 opt/staging/backups/manifest.txt

if grep -rIn --binary-files=without-match -E '\b(10\.67\.[0-9]{1,3}\.[0-9]{1,3})\b' profiles/*/honeyfs 2>/dev/null; then
  bad "real lab IP found in lure content"
else
  pass "zero real lab IPs in lure content"
fi

if [ "$(head -n1 profiles/cowrie-prof-med-v1/honeyfs/opt/staging/README.txt)" = "# order-staging-01 routine notes (rev 1.0)" ]; then
  pass "med natural header matches the pinned string"
else
  bad "med natural header differs from the pinned string"
fi

if [ "$(head -n1 profiles/cowrie-prof-high-v1/honeyfs/opt/staging/backups/manifest.txt)" = "# order-staging-01 backup manifest (rev 1.0)" ]; then
  pass "high manifest natural header matches the pinned string"
else
  bad "high manifest natural header differs from the pinned string"
fi

echo
if [ "$fail" -eq 0 ]; then echo "RESULT: PASS - bundle matches the manifest and the marker rules"; exit 0; fi
echo "RESULT: FAIL - $fail check(s) failed"; exit 1
