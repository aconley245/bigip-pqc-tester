# PQC-TPS

A standalone [PEP 723](https://peps.python.org/pep-0723/) Python script managed with `uv` for benchmarking the **Transactions Per Second (TPS)** and TLS handshake latency of Post-Quantum Cryptography (PQC) enabled HTTPS websites—both from a single host and distributed across multiple load-generator hosts, with optional live **F5 BIG-IP TMM CPU impact** telemetry.

## Features

- **PEP 723 + `uv` Native**: Inline `# /// script` metadata with lockfile (`pqc_tps.py.lock`) and isolated `uv`-managed virtual environment.
- **Built-in Modern PQC OpenSSL**: Uses `pyOpenSSL` + `cryptography` (bundled OpenSSL 4.x) so `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM512`, `MLKEM768`, and `MLKEM1024` work reliably regardless of the host OS OpenSSL version.
- **Preflight PQC Verification**: Probes the target first and reports negotiated TLS version, cipher suite, exact KEM/key-exchange group, certificate signature algorithm, and HTTP protocol (`HTTP/1.1` or `HTTP/2`).
- **Three Benchmark Modes**:
  - `handshake` (default): Fresh TCP + full TLS 1.3 handshake (`OP_NO_TICKET`, `Connection: close`) per transaction to measure PQC KEM TPS.
  - `keepalive`: Persistent TLS connections for steady-state HTTP/1.1 or HTTP/2 TPS.
  - `resumption`: TLS PSK session ticket reuse TPS.
- **F5 BIG-IP TMM CPU Impact Monitoring**:
  - Polls `/mgmt/tm/sys/tmm-info/stats` over iControl REST (`--bigip-host`) or `tmsh show sys tmm-info` over SSH (`--bigip-ssh`) before and during each benchmark pass.
  - Reports pre-test baseline, active 5s mean/peak TMM CPU %, hottest individual TMM core, delta CPU (`ΔCPU`), `TPS per 1% ΔCPU`, `ΔCPU per 1,000 TPS`, and per-TMM breakdown—including side-by-side PQC vs. classical CPU columns when using `--compare-classical` or `--compare`.
- **Multi-Host Cluster Load Generation**:
  - **Agent + Coordinator (`--agent` / `--agents`)**: Run persistent worker agents on multiple hosts with synchronized start barriers, live aggregated TPS + TMM CPU progress, and per-host breakdowns.
  - **SSH Fan-Out (`--ssh-hosts`)**: Orchestrate ad-hoc multi-host runs over SSH (with `--ssh-sync` to copy `pqc_tps.py` and `pqc_tps.py.lock` automatically).
- **PQC vs. Classical Comparison**: Run `--compare-classical` or `--compare X25519MLKEM768,SecP256r1MLKEM768,X25519` for side-by-side TPS, latency, and BIG-IP TMM CPU overhead analysis.

## Setup with `uv`

The script lockfile and virtual environment can be synced directly via `uv`:

```bash
uv lock --script pqc_tps.py
uv sync --script pqc_tps.py
```

## Single-Host Usage

Basic PQC full-handshake TPS test (20 concurrent tasks for 10 seconds):

```bash
uv run pqc_tps.py https://pqc.example.com/
```

Require PQC strictly (fail if the server falls back to a classical curve):

```bash
uv run pqc_tps.py https://pqc.example.com/ --pqc-only --require-pqc -c 32 -d 15
```

Compare `X25519MLKEM768` vs. classical `X25519` side-by-side:

```bash
uv run pqc_tps.py https://pqc.example.com/ --compare-classical -c 25 -d 10
```

Benchmark a lab VIP IP with self-signed cert, SNI override, HTTP/2, and 4 worker processes:

```bash
uv run pqc_tps.py https://pqc.lab.local/health \
  --target-ip 10.1.1.50 \
  --insecure \
  --http-version 2 \
  -w 4 -c 25 -d 20 \
  --json-out results.json
```

## F5 BIG-IP TMM CPU Monitoring

### Via iControl REST (`--bigip-host`)

Pass `--bigip-host` (and `--bigip-user` / `--bigip-pass`, `--bigip-token`, or `BIGIP_USER` / `BIGIP_PASS` / `BIGIP_TOKEN`; if password is omitted in an interactive terminal, you will be prompted securely). Automatically handles Basic Auth or TMOS auth tokens (`/mgmt/shared/authn/login`):

```bash
BIGIP_PASS='your-password' uv run pqc_tps.py https://bigip-17-5.aconley245.com \
  --bigip-host 10.1.1.245 \
  --bigip-user admin \
  --bigip-insecure \
  --compare-classical \
  -w 4 -c 25 -d 15
```

### Via SSH `tmsh` (`--bigip-ssh`)

If you prefer key-based SSH over iControl REST (works whether the BIG-IP user's shell is `bash` or `tmsh`):

```bash
uv run pqc_tps.py https://bigip-17-5.aconley245.com \
  --bigip-ssh root@10.1.1.245 \
  --compare-classical \
  -w 4 -c 25 -d 15
```

## Multi-Host Usage

### Option 1: Persistent Agent Daemons (`--agent` + `--agents`)

Start an agent on each load-generator host (optionally protected with `--auth-token` or `PQC_TPS_AUTH_TOKEN`):

```bash
# On host1, host2, host3:
uv run pqc_tps.py --agent --listen 0.0.0.0:9723 --auth-token mysecret
```

Run the benchmark from your coordinator host (with optional `--bigip-host` CPU tracking and `--include-local`):

```bash
uv run pqc_tps.py https://bigip-17-5.aconley245.com \
  --agents 10.0.0.11:9723,10.0.0.12:9723,10.0.0.13:9723 \
  --auth-token mysecret \
  --bigip-host 10.1.1.245 --bigip-user admin --bigip-insecure \
  -w 4 -c 32 -d 30 \
  --compare-classical
```

### Option 2: Ad-Hoc SSH Orchestration (`--ssh-hosts`)

If you have passwordless SSH (`BatchMode=yes`) to your Ubuntu load generators, you don't need to start agents manually:

```bash
uv run pqc_tps.py https://bigip-17-5.aconley245.com \
  --ssh-hosts ubuntu@10.0.0.11,ubuntu@10.0.0.12,ubuntu@10.0.0.13 \
  --ssh-sync \
  --bigip-ssh root@10.1.1.245 \
  -w 4 -c 32 -d 30
```

Both multi-host modes merge results across all hosts with unbiased global latency percentiles (`p50`/`p90`/`p95`/`p99`) and print **Per-Host Cluster Breakdown** and **F5 BIG-IP TMM CPU Impact** tables alongside the combined TPS summary.
