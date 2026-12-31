#!/bin/sh
set -e
cd "$(dirname "$0")/.."
CC=${CC:-arm-none-eabi-gcc}
L=out/m4
D=microcontroller
K=$L/pqm4/crypto_kem/ml-kem-768/m4fspeed
$CC -mcpu=cortex-m4 -mthumb -mfloat-abi=hard -mfpu=fpv4-sp-d16 -O3 -ffunction-sections -fdata-sections -Wall \
  --specs=nano.specs -nostartfiles -Wl,--gc-sections -T $D/nrf52832.ld \
  -I$L/pqm4/common -I$L/mupq/common -I$K -I$D \
  $D/board.c $D/drone.c $K/*.c $K/*.S $L/pqm4/common/keccakf1600.S $L/pqm4/common/aes.c $L/pqm4/common/aes-encrypt.S \
  $L/pqm4/common/aes-keyschedule.S $L/mupq/common/fips202.c $L/X25519-Cortex-M4/x25519-cortex-m4-gcc.s -o $L/pact_m4.elf
"${CC%gcc}size" $L/pact_m4.elf
