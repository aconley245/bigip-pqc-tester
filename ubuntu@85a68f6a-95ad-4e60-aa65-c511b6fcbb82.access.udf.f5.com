# PQC-TPS

A standalone [PEP 723](https://peps.python.org/pep-0723/) Python script managed with `uv` for benchmarking the **Transactions Per Second (TPS)** and TLS handshake latency of Post-Quantum Cryptography (PQC) enabled HTTPS websites.

## Features

- **PEP 723 + `uv` Native**: Inline `# /// script` metadata with lockfile (`pqc_tps.py.lock`) and isolated `uv`-managed virtual environment.
- **Built-in Modern PQC OpenSSL**: Uses `pyOpenSSL` + `cryptography` (bundled OpenSSL 4.x) so `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM512`, `MLKEM768`, and `MLKEM1024` work reliably regardless of the host OS OpenSSL version.
- **Preflight PQC Verification**: Probes the target first and reports negotiated TLS version, cipher suite, exact KEM/key-exchange group, certificate signature algorithm, and HTTP protocol (`HTTP/1.1` or `HTTP/2`).
- **Three Benchmark Modes**:
  - `handshake` (default): Fresh TCP + full TLS 1.3 handshake (`OP_NO_TICKET`, `Connection: close`) per transaction to measure PQC KEM TPS.
  - `keepalive`: Persistent TLS connections for steady-state HTTP/1.1 or HTTP/2 TPS.
  - `resumption`: TLS PSK session ticket reuse TPS.
- **PQC vs. Classical Comparison**: Run `--compare-classical` or `--compare X25519MLKEM768,SecP256r1MLKEM768,X25519` for side-by-side TPS and latency overhead analysis.
- **Multi-Process Scaling & Lab Targeting**: Scale load across CPU cores (`-w`), override SNI/target IP (`--sni`, `--target-ip`) for load-balancer/VIP testing, and export JSON reports (`--json`, `--json-out`).

## Setup with `uv`

The script lockfile and virtual environment can be synced directly via `uv`:

```bash
uv lock --script pqc_tps.py
uv sync --script pqc_tps.py
```

## Usage Examples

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

Test keep-alive HTTP TPS over an established PQC TLS session:

```bash
uv run pqc_tps.py https://pqc.example.com/ -m keepalive -c 50 -d 10
```
