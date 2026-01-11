# PBFT Demo (gRPC, Java 21)

A practical PBFT (Practical Byzantine Fault Tolerance) demo with 7 server nodes and a client driver. It showcases leader rotation, view changes, checkpointing, SmallBank benchmarking.

What you can get from this project:
- Run a full PBFT cluster locally and inspect logs, views, and checkpoints.
- Execute CSV-driven test sets or run the built-in SmallBank benchmark and export metrics.

## Prerequisites
- Java 21+
- macOS/Linux shell (Gradle wrapper included)
- Ports 50051-50057 (node servers) and 60000 (client replies) available

## 1) Build
```bash
./gradlew clean build
```

## 2) Generate Keys (run once)
Servers and clients load keys from the `keys` directory. Generate them once:
```bash

# Run the key generator main
java -cp build/classes/java/main org.example.security.KeyGenerator
```
This creates:
- Node keys under `keys/node/private/node<N>.key` and `keys/node/public/node<N>.pub` for N=1..7
- Client keys under `keys/client/private/<A..J>.key` and `keys/client/public/<A..J>.pub`

## 3) Start Servers (7 terminals)
Each server is started with its node ID (1..7). Example:
```bash
./gradlew runServer1
./gradlew runServer2
./gradlew runServer3
./gradlew runServer4
./gradlew runServer5
./gradlew runServer6
./gradlew runServer7
```

## 4) Run Client (Interactive CSV mode)
Use the built-in client driver to run test CSVs interactively.
```bash
# Uses test.csv by default; override with -PtestFile=my.csv
./gradlew runClient -PtestFile=test.csv
```
The client opens a small CLI. Available commands:
- `db` — Print datastore for all nodes (balances / SmallBank state)
- `log` — Print PBFT request log for all nodes
- `status <seq>` — Show per-node status for a specific sequence number
- `view` — Show all NEW-VIEW messages and re-proposed PrePrepares
- `checkpoint` — Show checkpoint proofs, last stable checkpoint, and stability
- `next` — Start the next queued test set
- `help` — Show help
- `quit` — Exit

What you can see:
- Which requests are PRE-PREPARE/PREPARE/COMMIT per (view, seq)
- View-change details with collected prepared proofs
- Checkpoint proofs and when a checkpoint becomes stable (2f+1 proofs)
- Node datastores for validation

## 5) Run the SmallBank Benchmark (non-interactive)
Start servers as in step 3, then run the benchmark driver:
```bash
# Start servers with benchmark enabled (recommended)
./gradlew runServer1 -PisBenchmarkEnabled=true
./gradlew runServer2 -PisBenchmarkEnabled=true
./gradlew runServer3 -PisBenchmarkEnabled=true
./gradlew runServer4 -PisBenchmarkEnabled=true
./gradlew runServer5 -PisBenchmarkEnabled=true
./gradlew runServer6 -PisBenchmarkEnabled=true
./gradlew runServer7 -PisBenchmarkEnabled=true

# In a separate terminal, run the benchmark client
./gradlew runSmallBank \
  -Psb.threads=16 \
  -Psb.warmupSeconds=5 \
  -Psb.durationSeconds=60 \
  -Psb.cooldownSeconds=5 \
  -Psb.seed=123 \
  -Psb.targetOpsPerSec=800 \
  -Psb.mix=balance=0.2,deposit_checking=0.2,transact_savings=0.2,write_check=0.1,send_payment=0.2,amalgamate=0.1 \
  -Psb.maxAmount=5
```
Outputs:
- Console summary with throughput and per-op latency percentiles
- CSV metrics under `persistent_storage/sb_metrics_<timestamp>.csv`


Disclaimer:

- I used ChatGPT for inital project scallfolding on the client side, which includes csv parsing, console commands.
- I have taken the help of LLMs while implementing smallBank/Benchmarking.
- I have used ChatGPT for writing the developer functions - printLog, printView, printStatus, printDB, printCheckpoint.
- I have taken inspiration from chatGPT while implementing the view change mechanism


