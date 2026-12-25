#!/bin/bash
# Runs every test against the simulated CIE, suites in parallel. No reader or real card involved.
# Usage: test.sh [core|ops|token|nss]   (default: all)
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="$(mktemp -d)"; trap 'rm -rf "$OUT"' EXIT
SSL="${OPENSSL:-/opt/homebrew/opt/openssl@3}"
F=(-std=c++20 -Wall -Wextra -Wno-unused-parameter -Wno-misleading-indentation -Wno-reorder -g -O1 -fsanitize=address,undefined -DCIE_TESTING "-I$SSL/include")
L=("$SSL/lib/libcrypto.a" -framework Security -framework CoreFoundation)
core()  { clang++ "${F[@]}" core/CieCard.cpp test/SimCard.cpp test/test_core.cpp "${L[@]}" -o "$OUT/core" && "$OUT/core"; }
ops()   { clang++ "${F[@]}" core/CieCard.cpp core/Ops.cpp core/Pcsc.cpp pkcs11/cie_pkcs11.cpp test/SimCard.cpp test/fake_pcsc.cpp test/test_ops.cpp "${L[@]}" -o "$OUT/ops" || return 1
    # 8 kinds of card, each in its own process
    local v rc=0 p=(); for v in 0 1 2 3 4 5 6 7; do "$OUT/ops" $v >"$OUT/ops.$v" 2>&1 & p+=($!); done
    for v in 0 1 2 3 4 5 6 7; do wait "${p[$v]}" || rc=1; cat "$OUT/ops.$v"; done; return $rc
}
token() { clang++ "${F[@]}" -fobjc-arc core/CieCard.cpp core/Ops.cpp token/CIEToken.mm test/SimCard.cpp test/test_token.mm "${L[@]}" -framework Foundation -framework CryptoTokenKit -o "$OUT/token" && "$OUT/token"; }
# The module inside Firefox's real NSS library
nss() {
    local lib=/Applications/Firefox.app/Contents/MacOS/libnss3.dylib
    [ -f "$lib" ] || { echo "saltato: Firefox non installato"; return 0; }
    clang++ -std=c++20 -O1 -DCIE_TESTING "-I$SSL/include" -dynamiclib core/CieCard.cpp core/Ops.cpp core/Pcsc.cpp pkcs11/cie_pkcs11.cpp test/SimCard.cpp test/fake_pcsc.cpp test/nss_module.cpp "${L[@]}" -Wl,-w -o "$OUT/m.dylib" &&
    clang++ -std=c++20 test/test_nss.cpp -Wl,-rpath,"$(dirname "$lib")" -o "$OUT/nss" && TMPDIR="$OUT" "$OUT/nss" "$lib" "$OUT/m.dylib"
}
[ $# -eq 1 ] && { "$1"; exit; }
pids=()
for s in core ops token nss; do "$s" >"$OUT/$s.log" 2>&1 & pids+=("$!:$s"); done
rc=0
for p in "${pids[@]}"; do wait "${p%%:*}" || rc=1; echo "== ${p##*:}"; cat "$OUT/${p##*:}.log"; done
exit $rc
