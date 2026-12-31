#!/bin/sh
set -e
cd "$(dirname "$0")/.."
OQS=${OQS_INSTALL_PATH:-$HOME/_oqs}
D=microcontroller
gcc -O2 -Wall -shared -fPIC -Iout/m4/mupq/common -I$D $D/drone.c $D/host.c out/m4/mupq/common/fips202.c out/m4/mupq/common/keccakf1600.c \
  -L"$OQS/lib" -Wl,-rpath,"$OQS/lib" -loqs -lcrypto -o out/m4/libdrone.so
PYTHONPATH=reference python3 $D/vectors.py out/m4/libdrone.so out/m4/vectors.h
