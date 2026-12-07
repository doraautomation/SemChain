# SemChain

SemChain: A Decentralized, Risk-Adaptive Consensus Middleware for Verified Commit Validation in
Collaborative Workflows

For every commit, SemChain

1. computes a **structural fingerprint** from the statement-level difference between the abstract
   syntax trees before and after the commit, and assigns a risk tier: a commit is `HIGH` if its
   size reaches `theta`, if it changes a guard, an exception handler or the lock order of a
   function, or if it adds a file or contains a file that cannot be parsed; otherwise it is `LOW`
   (Structural Extraction),
2. checks the change with static rules and with the result of the commit's tests. The tests run
   once, on an executor chosen from the previous block header (twice, on two executors, for `HIGH`
   blocks); the executor signs an Ed25519 attestation that the other validators verify instead of
   re-running the tests (Commit Validity Check, Execute and Attest),
3. decides with a risk-adaptive protocol: `LOW` blocks use a one-phase commit (1PC), `HIGH` blocks a
   two-phase quorum commit (2PQC) in which a majority of the cluster's validators recompute the
   fingerprint and the tier on their own and vote (Risk-Adaptive Consensus).

Clusters work on disjoint blocks and never wait for one another.

## Repository layout

```
semchain.py               SemChain (all modules in one file)
centralized_parallel.py   Current CI baseline: a central scheduler with a queue and MPI workers
requirements.txt          Python dependencies
scripts/setup.sh          one-time setup
BugsInPy/                 created by setup (clone of the benchmark)
repos/                    project clones, created on the first run
work/                     test environments, created on the first run
results/                  outputs of each run
```

## Requirements

- Linux, macOS or WSL with `bash` and `git` (native Windows is not supported: the test
  environments are built with `bash`)
- Python 3.8 or newer to run SemChain, and Python 3.8 for the BugsInPy test environments
  (installed by setup with `uv`)
- An MPI implementation, for example `sudo apt install -y openmpi-bin libopenmpi-dev`
  (macOS: `brew install open-mpi`)
- Docker, only for the SWE-smith dataset (`sudo apt install -y docker.io`)

## Setup

```bash
bash scripts/setup.sh
```

This installs the Python packages (`mpi4py`, `cryptography`, `uv`), installs Python 3.8 with `uv`,
and clones BugsInPy. Project repositories and test environments are created on the first run, so
that run is slow.

## Running SemChain

There are two ways to map validators onto MPI.

**Validator threads (default).** Every MPI rank is one cluster, and its `--validators`
validators run as threads in that process.

```bash
# 5 clusters x 30 validators, all of BugsInPy
mpiexec -n 5 python semchain.py

# one project
mpiexec -n 5 python semchain.py --projects black

# exactly 100 commits (whole bugs, fix and reverse together)
mpiexec -n 5 python semchain.py --commits 100

# 5 clusters x 20 validators
mpiexec -n 5 python semchain.py --validators 20
```

**Validator processes (`--validator-procs`).** Every validator is its own MPI rank, so the
number of ranks is clusters x validators. Rank `r` belongs to cluster `r mod C`, so when the ranks
fill the hosts in order, every cluster has validators on every host. Fingerprints, attestations,
PREPARE messages, votes and decisions are MPI messages, and every validator validates each block on
its own.

```bash
# 5 clusters x 30 validators = 150 ranks on 5 hosts (6 validators of each cluster per host)
mpiexec -n 150 --hostfile hosts --map-by ppr:30:node python semchain.py --validator-procs --validators 30

# 1 cluster x 30 validators spread over 5 hosts
mpiexec -n 30 --hostfile hosts --map-by ppr:6:node python semchain.py --validator-procs --validators 30
```

At start-up the run prints how many hosts cluster 0 spans, so the placement can be checked. Both
modes take the same decisions on the same commits.

A small run to check the installation:

```bash
mpiexec -n 2 python semchain.py --projects black --commits 20 --validators 5
```

### Fault and ablation experiments

```bash
# validators whose repository serves tampered code (validator ids 0 .. clusters*validators-1)
mpiexec -n 5 python semchain.py --faulty-validators 3,40,77

# validators that sign false test results, flipped or always "passed"
mpiexec -n 5 python semchain.py --lying-validators 5,41 --lie-mode always-pass

# consensus ablation: every block through 1PC, or through 2PQC
mpiexec -n 5 python semchain.py --consensus always-1pc
mpiexec -n 5 python semchain.py --consensus always-2pqc

# execution ablation: every validator runs the tests itself
mpiexec -n 5 python semchain.py --execution replicated

# check ablation: tests only (what CI decides), or static checks only
mpiexec -n 5 python semchain.py --checks tests-only
mpiexec -n 5 python semchain.py --checks static-only

# old size-only risk rule, no second executor, emulated 5 ms vote delay
mpiexec -n 5 python semchain.py --risk-rule size --second-executor off --vote-delay-ms 5
```

### Current CI baseline

`centralized_parallel.py` models a central CI service: MPI rank 0 keeps the queue of commits and
hands them to worker ranks as they become free; each worker runs up to `--slots` commits' tests at a
time; a commit is accepted if its tests pass. It imports the commit selection, the test
environments and the test runner from `semchain.py`, so both are compared on the same commits and
tests.

```bash
# 1 scheduler + 5 workers, 100 commits
mpiexec -n 6 python centralized_parallel.py --semchain semchain.py --slots 2 --commits 100 --seed 0
```

It writes `parallel_ci_performance.csv` (latency, throughput, accuracy) and
`parallel_ci_commits.csv` (one row per commit).

### SWE-smith

SWE-smith uses one Docker image per project, and tests run in it without network access.

```bash
mpiexec -n 5 python semchain.py --dataset swesmith --swesmith-repo oauthlib
mpiexec -n 5 python semchain.py --dataset swesmith --swesmith-repo oauthlib --swesmith-methods pr_
```

`--swesmith-repo` is a substring of the repository name; the matching rows are downloaded from
Hugging Face on the first run and cached in `work/swesmith/`.

## Labelled data

Every bug gives two commits.

| Commit id                   | Change         | Expected verdict                |
|-----------------------------|----------------|---------------------------------|
| `<project>-<bug>-fix`       | buggy to fixed | accept (a correct change)       |
| `<project>-<bug>-introduce` | fixed to buggy | reject (re-introduces the bug)  |

Tests are those of the fixed version, so a reverse commit runs against the tests that expose its bug.

## Outputs

Each run writes to `--out` (default `results/`).

| File              | Content |
|-------------------|---------|
| `commits.csv`     | one row per commit: tier, risk reasons, executors and their results, flags of Checks 1, 2, 3 and 5, verdict, reason, fingerprint |
| `blocks.csv`      | one row per block: consensus path, votes, decision and expected outcome |
| `ledger.jsonl`    | the committed blocks |
| `timing.csv`      | time per component of the slowest cluster, test runs, executor disagreements, bad blocks committed, votes and messages per 2PQC block, accuracy |
| `performance.csv` | one appended line per run (for scalability and ablation experiments); its last column says whether validators ran as threads or processes |

Environment setup is measured separately and excluded from the total time and the throughput.

## Options

| Option | Default | Meaning |
|--------|---------|---------|
| `--dataset` | `bugsinpy` | `bugsinpy` or `swesmith` |
| `--projects` | all | only these BugsInPy projects |
| `--exclude` | `keras-12,PySnooper-2` | bugs to skip, as `project-bug` |
| `--commits` | `0` (all) | use exactly this many commits (whole bugs), replayed if more are asked for than exist |
| `--repeat` | `1` | replay the labelled commits R times |
| `--seed` | `0` | seed for the commit order and the sampling |
| `--validators` | `30` | validators per cluster |
| `--validator-procs` | off | every validator is its own MPI rank (ranks = clusters x validators) |
| `--block-size` | `1` | commits per block |
| `--w` | `1.0` | weight in the size score |
| `--theta` | `2.0` | size threshold: a commit with `w * (added + deleted) >= theta` is `HIGH` |
| `--risk-rule` | `structural` | `structural`: `HIGH` if large, or a guard, handler or lock changes, or a file is new or unparsable; `size`: `HIGH` only if large |
| `--critical-ops` | `.*` | regular expression of critical function names (Check 1) |
| `--second-executor` | `high` | a second executor re-runs the tests of `HIGH` blocks; `off` or `all` |
| `--consensus` | `adaptive` | `adaptive`, `always-1pc` or `always-2pqc` |
| `--execution` | `single` | `single` (one executor + attestation) or `replicated` (every validator runs the tests) |
| `--checks` | `all` | `all`, `tests-only` or `static-only` |
| `--round-size` | `8` | validators asked in each 2PQC round; voting stops once the outcome is decided |
| `--vote-delay-ms` | `0` | emulated delay added to every 2PQC vote |
| `--no-vote-cache` | off | thread mode only: every validator recomputes its own validation instead of sharing one result per distinct replica |
| `--test-timeout` | `300` | seconds before a test run counts as a suspected infinite loop |
| `--no-test-low` | off | `LOW` commits get static checks only, instead of also being tested |
| `--exec-workers` | `0` | parallel test runs per cluster (0 = CPU cores divided by clusters); per validator with `--validator-procs` (0 = 1) |
| `--faulty-validators` | none | validator ids whose repository serves tampered code |
| `--lying-validators` | none | validator ids that sign false test results |
| `--lie-mode` | `flip` | what lying validators report: the opposite result, or `always-pass` |
| `--pythons` | auto | for example `3.7=/path/python3.7,3.8=/path/python3.8` |
| `--swesmith-repo` | none | SWE-smith project, part of the repository name |
| `--swesmith-methods` | none | bug-type prefixes, for example `pr_` or `func_pm_remove_cond` |
| `--swesmith-file` | none | local JSONL copy of the dataset |
| `--bugsinpy`, `--repos`, `--work`, `--out` | next to the script | directories |

## How the prototype is organised

| Module in `semchain.py` | Role |
|-------------------------|------|
| Local Repository | file access through one `git cat-file --batch` process per project |
| Diff-AST | statement-level structural difference between two versions of a file; guards, exception handlers and the ordered lock acquisitions of every function |
| Structural Extraction | fingerprint (SHA-256 of the added and deleted statements, errors, unparsed files and parser version), risk reasons and tier of each commit and block |
| Commit Validity Check | Check 1 guard removed in a critical function, Check 2 exception handler removed, Check 3 lock removed or reordered, Check 4 failing, crashing or timed-out tests, Check 5 new version does not compile; plus attestation checks and executor disagreement |
| Test Environments | `uv` virtual environments for BugsInPy, Docker images for SWE-smith |
| Execute and Attest | executor selection, test run, Ed25519 attestation and its verification |
| Risk-Adaptive Consensus | block chain and seed checks, 1PC for `LOW` blocks, 2PQC with early stop for `HIGH` blocks |

The seed of a block is the hash of the previous block header in the cluster's chain, so it is fixed
before the proposer forms the block. The first executor of a commit is chosen among the validators
other than the proposer from the SHA-256 digest of the seed and the commit identifier; the second
executor of a `HIGH` block is chosen in the same way among the remaining validators. Every validator
can recompute both choices, and a block whose executors report different outcomes is rejected.

## Notes

- The analysis covers Python code only; projects with substantial C, C++ or Cython code are outside
  its reach. Only Diff-AST is Python-specific.
- A commit that fails the static checks is not executed, since its verdict is already decided.
- The majority quorum tolerates fewer than half crashed, tampered or wrongly voting validators per
  cluster. It is not a Byzantine fault-tolerant protocol: two colluding executors of a `HIGH` block,
  or a dishonest proposer of a `LOW` block, can still commit a faulty change, although the
  signed attestations identify them.
