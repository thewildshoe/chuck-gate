# chuck-gate

A small approval gate for paid API calls. It runs on a private server that is
reachable over a private network only. It holds the provider keys, keeps
budgets, writes a log that cannot be edited quietly, and asks its owner on a
phone page, with a passkey, before anything is changed or approved.

**State:** under test with a made-up provider and made-up keys. It is one
person's project and is not offered for use by others. There is no support and
no licence: all rights are reserved.

## What is here

| Folder | What it is |
|---|---|
| `gate/` | The gate itself (plain Python with the `cryptography` package), its service definitions and its settings examples. This folder is exactly what a release holds |
| `server/setup.sh` | The setup script for a new server, with the words for one release still to be filled in |
| `trial/setup.sh` | The same script filled in for the release named in it, with the made-up provider |
| `releases/` | Release archives, each named by its fingerprint |

## Why downloading from here needs no trust in this place

- A release is named by its **fingerprint**, which is computed from the
  content of every file in it.
- The setup script names one archive by its SHA-256 and one fingerprint, and
  stops if either differs. The few lines that start the setup script name the
  script by its SHA-256 in the same way.
- A running gate installs another release only after its owner has pasted
  that release's fingerprint on the phone page and confirmed with the passkey.
  The gate computes the fingerprint of what it downloaded itself.

So a changed file here is refused, not installed.

## Not here

No key, password or personal setting is in this repository, and none belongs
in it. The value `fk-test-NOT-A-REAL-KEY-0123456789abcdef` in the trial files
is made up, for the made-up provider that runs beside the gate in a trial.
