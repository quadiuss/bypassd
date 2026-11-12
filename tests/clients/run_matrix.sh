#!/usr/bin/env bash
# Coverage matrix: each TLS client makes one HTTPS request to a blocked host through `bypass run`.
# Usage: BYPASSD_STATE=/some/dir tests/clients/run_matrix.sh [HOST]
set -u
HOST="${1:-store.steampowered.com}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
D="$ROOT/tests/clients"
TMP="$(mktemp -d)"
export BYPASSD_STATE="${BYPASSD_STATE:-$TMP/state}"
cd "$ROOT"
run(){ timeout 240 python3 -m bypassd.cli run -- "$@" 2>&1 | grep -vE 'IPv6|interfaces|listening|\[bypassd\]|Picked up' | tail -1; }
sed "s/store.steampowered.com/$HOST/g" "$D/requests_get.py" > "$TMP/requests_get.py"
sed "s/store.steampowered.com/$HOST/g" "$D/urllib_get.py" > "$TMP/urllib_get.py"
sed "s/store.steampowered.com/$HOST/g" "$D/node_get.js" > "$TMP/node_get.js"
sed "s/store.steampowered.com/$HOST/g" "$D/go_get.go" > "$TMP/go_get.go"
sed "s/store.steampowered.com/$HOST/g" "$D/ruby_get.rb" > "$TMP/ruby_get.rb"
sed "s/store.steampowered.com/$HOST/g" "$D/Main.java" > "$TMP/Main.java"
echo "curl:    $(run curl -sS -o /dev/null -w '%{http_code}' --max-time 30 https://$HOST/)"
echo "wget:    $(run sh -c "wget -q -O /dev/null https://$HOST/ && echo OK || echo FAIL")"
echo "urllib:  $(run python3 $TMP/urllib_get.py)"
echo "requests:$(run python3 $TMP/requests_get.py)"
echo "node:    $(run node $TMP/node_get.js)"
echo "go:      $(run sh -c "cd $TMP && go run go_get.go 2>&1 | tail -1")"
echo "ruby:    $(run ruby $TMP/ruby_get.rb)"
echo "java:    $(run sh -c "cd $TMP && javac Main.java 2>&1 | tail -1 && java -cp $TMP Main")"
echo "git:     $(run sh -c "git ls-remote https://$HOST/x.git 2>&1 | tail -1")"
echo "w3m:     $(run sh -c "w3m -dump https://$HOST/ 2>&1 | head -1")"
rm -rf "$TMP"
