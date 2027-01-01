<div align="center">

# A Hybrid Post-Quantum Authentication and Key Establishment Protocol for Secure Communication in NTN-Enabled Internet of Drones

**Reference implementation, formal models, measurement data and scripts for PACT**

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![ML-KEM-768](https://img.shields.io/badge/KEM-ML--KEM--768-6A1B9A)
![X25519](https://img.shields.io/badge/DH-X25519-00695C)
![Tamarin](https://img.shields.io/badge/Tamarin-12%20lemmas%20verified-2E7D32)
![CryptoVerif](https://img.shields.io/badge/CryptoVerif-query%20proved-2E7D32)
[![Licence](https://img.shields.io/badge/Licence-PolyForm%20Noncommercial%201.0.0-B71C1C)](LICENSE.md)

[Overview](#overview) •
[Files](#repository-layout) •
[Install](#installation) •
[Run](#step-by-step-guide) •
[Results](#expected-results) •
[Troubleshooting](#troubleshooting) •
[Licence](#licence)

</div>

---

## Overview

PACT stands for Post-quantum Authentication with Capture-resilient Tickets. It lets a drone and its mission control authenticate each other and agree on session keys over a non-terrestrial network (NTN), which is a radio network that runs through satellites.

| Property | How PACT provides it |
|---|---|
| Hybrid key exchange | ML-KEM-768 and X25519 secrets enter one chained key schedule |
| Drone identity | Static keys are derived from a physical unclonable function (PUF) seed and never stored |
| Freshness | A monotonic counter replaces timestamps |
| Fast reconnection | A single-use ticket carries telemetry in one flight |
| Size on air | 4792 bytes for the full handshake |

```mermaid
sequenceDiagram
    participant D as Drone
    participant M as Mission control
    Note over D: Rebuild static keys from the PUF seed
    D->>M: Msg1 (2344 B) ephemeral keys, ct1, encrypted identity and counter
    Note over M: Check the counter, derive the keys
    M->>D: Msg2 (2400 B) ct2, X25519 key, wrapped ct3, confirmation, 8 tickets
    Note over D: Verify mission control
    D->>M: Msg3 (48 B) confirmation
    Note over M: Verify the drone, advance the counter
    Note over D,M: Secure session with one key per direction
    D-->>M: Rejoin after an outage, one flight with one ticket
```

## Repository layout

```text
.
├── README.md
├── LICENSE.md
├── NOTICE
├── requirements.txt
├── reference/
│   ├── pact.py
│   ├── test_pact.py
│   ├── bench_handshake.py
│   ├── bench_board.py
│   └── results/
├── microcontroller/
│   ├── drone.c, drone.h
│   ├── board.c, nrf52832.ld
│   ├── host.c, vectors.py, vectors.h
│   ├── fetch.sh, test.sh, build.sh
│   └── results/
├── rejoin/
│   ├── rejoin.py
│   └── results/
├── puf/
│   ├── acquire.py
│   ├── analyze.py
│   ├── plot.py
│   ├── data/session_1.json ... session_5.json
│   └── results/
├── emulation/
│   ├── Dockerfile
│   ├── emu.py
│   ├── summarise.py
│   ├── plot.py
│   ├── config/
│   └── results/
└── formal/
    ├── tamarin/
    │   ├── pact_full.spthy
    │   ├── run.sh
    │   └── results/
    └── cryptoverif/
        ├── pact_cascade.cv
        ├── run.sh
        └── results/
```

| File | Purpose |
|---|---|
| `reference/pact.py` | Enrolment and the three-message handshake |
| `reference/test_pact.py` | Self-check of keys, counter rule and message sizes |
| `reference/bench_handshake.py` | Times 300 handshakes, both parties included |
| `reference/bench_board.py` | Times the drone and mission control separately on a Linux board |
| `microcontroller/drone.c` | Drone side of the handshake in C |
| `microcontroller/board.c` | Benchmark program for the nRF52832, a Cortex-M4 microcontroller |
| `microcontroller/vectors.py` | Checks the C code against `reference/pact.py` and writes test sessions |
| `rejoin/rejoin.py` | Tickets, puncturable pseudorandom function, self-test and timing |
| `puf/acquire.py` | Reads PUF responses from a board over a serial port |
| `puf/analyze.py` | Computes error rates and sizes the fuzzy extractor |
| `puf/plot.py` | Draws the bit stability figure |
| `puf/data/session_*.json` | Raw responses from five power cycles |
| `emulation/emu.py` | Runs each scheme over an emulated satellite link |
| `emulation/summarise.py` | Turns raw runs into medians, means and 95th percentiles |
| `emulation/plot.py` | Draws completion time against packet loss |
| `emulation/config/*.json` | Settings for the loss, outage and smoke runs |
| `emulation/results/*.out` | Raw measurements, one JSON record per line |
| `formal/tamarin/pact_full.spthy` | Symbolic model with 12 lemmas |
| `formal/cryptoverif/pact_cascade.cv` | Computational model of session-key secrecy |

## Requirements

| Part | Needs |
|---|---|
| Handshake, rejoin, PUF analysis, plots | Python 3.12, CMake, Ninja, a C compiler, OpenSSL headers |
| Microcontroller build | Arm GNU toolchain 9-2020-q2, and an nRF52832 board to run it |
| Network emulation | Linux with Docker |
| Symbolic proof | [Tamarin 1.10.0](https://github.com/tamarin-prover/tamarin-prover/releases/tag/1.10.0) and [Maude 3.4](https://github.com/maude-lang/Maude/releases) |
| Computational proof | [CryptoVerif 2.12](https://cryptoverif.inria.fr) |
| New PUF readings only | A board running [stnolting/fpga_puf](https://github.com/stnolting/fpga_puf) |

The steps below were run on Ubuntu 24.04. Each part works alone, so you can install only what you need.

## Installation

**1. Install the system packages**

```bash
sudo apt-get update
sudo apt-get install -y python3-venv git cmake ninja-build gcc libssl-dev
```

**2. Clone the repository**

```bash
git clone https://github.com/csshafiqahmed/Hybrid-Post-Quantum-Authentication-and-Key-Establishment-Protocol-for-NTN-Enabled-Internet-of-Drones.git pact
cd pact
```

**3. Build liboqs with ML-KEM-768 only**

```bash
git clone --depth 1 --branch 0.17.0 https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs
cmake -S /tmp/liboqs -B /tmp/liboqs/build -GNinja -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_MINIMAL_BUILD="KEM_ml_kem_768" -DCMAKE_INSTALL_PREFIX="$HOME/_oqs"
cmake --build /tmp/liboqs/build --target install
```

The Python wrapper looks in `$HOME/_oqs` by default, so no extra path is needed.

**4. Create the Python environment**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Step-by-step guide

Run every command from the root of the repository with the environment active. New output goes to `out/`, which Git ignores, so the published results stay untouched.

```bash
mkdir -p out
```

### Step 1. Check the handshake

This runs `reference/test_pact.py`.

```bash
python reference/test_pact.py
```

The last line should read `ALL CHECKS PASSED`, and the byte count should show 2344, 2400 and 48 bytes.

### Step 2. Time the handshake

This runs `reference/bench_handshake.py` and writes `out/handshake_timing.json`.

```bash
python reference/bench_handshake.py out/handshake_timing.json
```

On a Raspberry Pi 4 or another Linux board with four cores, `reference/bench_board.py` times each party and each operation. It pins itself to core 3 and logs clock speed, temperature and load.

```bash
python reference/bench_board.py out/handshake_board.json
```

On Debian 11 the system OpenSSL is older than liboqs expects, so add `-DOQS_USE_OPENSSL=OFF` to the first `cmake` command. The published run used that option and Python 3.12.

### Step 3. Test and time the rejoin

This runs `rejoin/rejoin.py`. It accepts a valid flight, then refuses a replay, a forged cookie, a command-class payload and a modified ciphertext.

```bash
python rejoin/rejoin.py | tee out/rejoin_bench.txt
```

### Step 4. Analyse the PUF readings

This runs `puf/analyze.py` and `puf/plot.py` on the five files in `puf/data/`.

```bash
python puf/analyze.py --out out/puf_results.json
python puf/plot.py out/puf_stability.png
```

To record a new session from your own board, change the port and run the command below. Power the board off fully between sessions.

```bash
python puf/acquire.py --port /dev/ttyUSB1 --reads 30 --out out/session_1.json
```

### Step 5. Rebuild the network results from the raw data

This reads the 26,300 published runs and needs no Docker.

```bash
python emulation/summarise.py loss out/loss_summary.json emulation/results/loss.out
python emulation/summarise.py outage out/outage_summary.json emulation/results/outage.out
python emulation/plot.py out/loss_summary.json out/completion_loss.png
cmp out/loss_summary.json emulation/results/loss_summary.json && echo MATCH
cmp out/outage_summary.json emulation/results/outage_summary.json && echo MATCH
```

### Step 6. Run the network emulation again

The container needs `--privileged` because it creates network namespaces and link rules. Build the image first.

```bash
docker build -t pact-netem emulation
```

Start with the smoke run, which takes about 15 seconds.

```bash
docker run --rm --privileged -v "$PWD":/w -w /w pact-netem python3 emulation/emu.py emulation/config/smoke.json out/smoke.out
python emulation/summarise.py loss out/smoke_summary.json out/smoke.out
```

Then run the full campaign, which has 18,000 loss runs and 8,000 outage runs. Lower `parallel` in the two configuration files if your machine has fewer than 30 free cores.

```bash
docker run --rm --privileged -v "$PWD":/w -w /w pact-netem python3 emulation/emu.py emulation/config/loss.json out/loss.out
docker run --rm --privileged -v "$PWD":/w -w /w pact-netem python3 emulation/emu.py emulation/config/outage.json out/outage.out
```

An interrupted campaign can be restarted with the same command. Finished settings are skipped.

### Step 7. Check the symbolic proof

This runs `formal/tamarin/run.sh` with `tamarin-prover` and `maude` on your `PATH`. `JOBS` sets how many lemmas are proved at once.

```bash
JOBS=4 ./formal/tamarin/run.sh
```

To prove one lemma, give its name.

```bash
./formal/tamarin/run.sh rejoin_single_use
```

Full proofs are written to `formal/tamarin/out/`. Each lemma took between 144 and 202 seconds and less than 1 GB of memory when all 12 ran together on a server with 16 cores and 32 threads.

### Step 8. Check the computational proof

This runs `formal/cryptoverif/run.sh` with `cryptoverif` on your `PATH`.

```bash
./formal/cryptoverif/run.sh
```

The last line should read `All queries proved.` The game sequence is written to `formal/cryptoverif/out/cascade.out`.

### Step 9. Check and build the microcontroller port

`fetch.sh` downloads pqm4, mupq and the X25519 assembly at the versions we measured. `test.sh` runs the C code on your computer against `reference/pact.py`.

```bash
./microcontroller/fetch.sh
./microcontroller/test.sh
```

The last line should read `200 handshakes identical, 9 tampered Msg2 rejected, 24 GCM cases match`.

With `arm-none-eabi-gcc` on your `PATH`, the next command writes `out/m4/pact_m4.elf`. Flash it to an nRF52832 board and read the results from the serial port.

```bash
./microcontroller/build.sh
```

The build uses the ten published sessions in `microcontroller/vectors.h`. The random inputs come from these sessions, so the cycle counts leave out random number generation.

## Hardware used

| Platform | Specification | Used for |
|---|---|---|
| Laptop | Intel Core i5-7360U, 2 cores at 2.3 GHz, 8 GB memory, macOS | Handshake and rejoin timing |
| Server | Intel Xeon w5-2465X, 16 cores, 64 GB memory, Ubuntu 24.04 | Link emulation and formal proofs |
| Raspberry Pi 4 Model B | Arm Cortex-A72, 4 cores at 1.8 GHz | Handshake and rejoin timing |
| Two DWM1001 boards on FIT IoT-LAB | Nordic nRF52832, Arm Cortex-M4 at 64 MHz, 64 kB memory, 512 kB flash | Drone-side timing and stack |
| Digilent Arty A7-100T | Xilinx XC7A100T FPGA | PUF measurement |

## Expected results

### Handshake and rejoin

| Quantity | Value | Published file |
|---|---|---|
| Handshake size | 4792 bytes | printed by `reference/test_pact.py` |
| Handshake computation, both parties | 1.57 ms at the 10th percentile | `reference/results/handshake_timing.json` |
| Rejoin flight accepted | 54 µs median | `rejoin/results/rejoin_bench.txt` |
| Replay refused | 6.3 µs median | `rejoin/results/rejoin_bench.txt` |

The next table gives medians on a Raspberry Pi 4 Model B at 1.8 GHz, from `reference/results/handshake_raspberry_pi_4.json` and `rejoin/results/rejoin_bench_raspberry_pi_4.txt`.

| Quantity | Raspberry Pi 4 |
|---|---|
| Drone side of the handshake | 1.93 ms |
| Mission control side | 1.99 ms |
| Full handshake | 3.92 ms |
| Key regeneration at boot | 0.29 ms |
| Rejoin flight accepted | 94 µs |
| Replay refused | 2.2 µs |

The next table gives medians over 100 handshakes on an nRF52832 at 64 MHz, from `microcontroller/results/`. Two boards gave the same counts.

| Quantity | Cycles | Time |
|---|---|---|
| Drone side of the handshake | 10,721,906 | 167.5 ms |
| Key regeneration at boot | 1,933,284 | 30.2 ms |
| ML-KEM-768 key generation | 958,987 | 15.0 ms |
| ML-KEM-768 encapsulation | 981,260 | 15.3 ms |
| ML-KEM-768 decapsulation | 1,028,708 | 16.1 ms |
| X25519 | 563,550 | 8.8 ms |

The peak stack is 8092 bytes. The identity, the session state and the message buffers need a further 12 kilobytes. Times depend on the processor. Sizes do not.

### PUF behaviour

The five sessions returned 140 responses. Three of them were all zero, which marks a failed read, and the analysis uses the other 137.

| Quantity | Value |
|---|---|
| Bits that never flipped | 89 of 96 |
| Error rate per read | 2.40%, upper bound 2.67% |
| Error rate after masking 7 bits | 0.00%, upper bound 0.031% |
| Helper data after masking | 96 bits with BCH(255,223,4) × 3 |

The figure below shows where the seven unstable bits sit.

<p align="center">
  <img src="puf/results/puf_stability.png" width="620" alt="Flip rate of each PUF response bit over five sessions">
  <br><em>Bit stability of the PUF over five sessions</em>
</p>

### Completion time over satellite links

Values are medians without packet loss, from `emulation/results/loss_summary.json`.

| Scheme | GEO, 541 ms | LEO, 45 ms |
|---|---|---|
| PACT | 1.82 s | 70 ms |
| PACT rejoin | 0.32 s | 23 ms |
| KEMTLS-PDK, server authentication | 1.82 s | 70 ms |
| KEMTLS-PDK, mutual | 3.13 s | 73 ms |
| Post-quantum TLS 1.3, mutual | 2.70 s | 71 ms |
| SLAP-IoD | 0.94 s | 68 ms |

GEO is geostationary orbit and LEO is low earth orbit. The next figure shows how the mean grows with loss.

<p align="center">
  <img src="emulation/results/completion_loss.png" width="460" alt="Mean completion time against packet loss on GEO and LEO links">
  <br><em>Mean completion time against packet loss</em>
</p>

### Formal verification

Tamarin reports `verified` for each of the 12 lemmas.

| Lemma | Steps |
|---|---|
| `executable` | 25 |
| `secrecy_if_pq_holds` | 155 |
| `secrecy_if_cl_holds` | 45 |
| `injagree_M_authenticates_D_kci` | 40 |
| `injagree_D_authenticates_M_kci` | 45 |
| `pfs` | 281 |
| `injagree_M_authenticates_D_kci_pqbroken` | 26 |
| `injagree_D_authenticates_M_kci_pqbroken` | 31 |
| `pfs_pqbroken` | 67 |
| `rejoin_single_use` | 8 |
| `rejoin_authentic` | 185 |
| `rejoin_payload_secrecy` | 98 |

A name ending in `pqbroken` means that the lemma holds even when ML-KEM is broken. CryptoVerif proves secrecy of the exported session key from the ML-KEM half of the handshake. Authentication, forward secrecy and the rejoin are covered by the Tamarin model.

## Scope

- The code is a reference for correctness and message sizes. It is not constant-time and should not be deployed on a drone as it stands.
- `reference/pact.py` fills the eight ticket slots of Msg2 with values of the correct size. The full ticket logic is in `rejoin/rejoin.py`.
- The emulation sends messages of the exact size of each scheme and measures the network. Computation time is measured separately in Steps 2, 3 and 9.
- When an outage begins, the emulator blocks new packets and still delivers those already in transit. A real link may lose them.

## Troubleshooting

| Problem | Fix |
|---|---|
| `import oqs` starts a long build | liboqs was not found in `$HOME/_oqs`, so repeat step 3 of the installation or set `OQS_INSTALL_PATH` |
| `Operation not permitted` in the emulation | Add `--privileged` to the `docker run` command |
| `tamarin-prover: not found` | Add the folders of `tamarin-prover` and `maude` to `PATH` |
| CryptoVerif cannot find its library | Keep `default.cvl` in the same folder as the `cryptoverif` program |
| Files in `out/` belong to root | Run `sudo chown -R "$USER" out` |

## Citation

If you use this work, please cite the article by its title, *A Hybrid Post-Quantum Authentication and Key Establishment Protocol for Secure Communication in NTN-Enabled Internet of Drones*. The full reference will be added here after publication.

## Licence

Copyright 2026 Shafiq Ahmed. This repository is available under the [PolyForm Noncommercial License 1.0.0](LICENSE.md). You may use, change and share it for noncommercial purposes, which include research, teaching and personal study. Anyone who shares a copy must pass on the licence terms and the line in [NOTICE](NOTICE). Commercial use needs separate permission from the copyright holder.

The tools listed below keep their own licences.

## Acknowledgements

This work uses [liboqs](https://github.com/open-quantum-safe/liboqs), [pyca/cryptography](https://github.com/pyca/cryptography), [fpga_puf](https://github.com/stnolting/fpga_puf) by Stephan Nolting, [pqm4](https://github.com/mupq/pqm4), [mupq](https://github.com/mupq/mupq), [X25519-Cortex-M4](https://github.com/Emill/X25519-Cortex-M4) by Emil Lenngren, [Tamarin](https://tamarin-prover.com) and [CryptoVerif](https://cryptoverif.inria.fr).

The microcontroller experiments were carried out using [FIT IoT-LAB](https://www.iot-lab.info), one of the precursor infrastructures of the SLICES-FR testbed.
