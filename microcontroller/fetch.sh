#!/bin/sh
set -e
cd "$(dirname "$0")/.."
mkdir -p out/m4
get() {
    [ -d "out/m4/$1" ] || git clone -q "$2" "out/m4/$1"
    git -C "out/m4/$1" checkout -q "$3"
}
get pqm4 https://github.com/mupq/pqm4 4f3dd6d40ec1693018bd7c516f99bb7201f49454
get mupq https://github.com/mupq/mupq 9b966d8c9f7a1e6b7c45daf8eb9c88619c73a07e
get X25519-Cortex-M4 https://github.com/Emill/X25519-Cortex-M4 e85f816701fa7b908d3442398a7c8ff1741c4fe6
