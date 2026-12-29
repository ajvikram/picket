# Picket

A local home-network defender agent. It plants decoy services on your network,
watches for anything that touches them, and — with an LLM you bring yourself —
explains in plain words what happened and what to do. It changes nothing on your
devices and needs no router access.

Working name. Early scaffold, not finished.

## How it works

Four stages, all on one machine, all local:

```
collectors  →  detectors (deterministic)  →  LLM (explains only)  →  you
```

- **Collectors** gather signal without sitting in the traffic path: decoy TCP
  services (honeypots) and an optional read-only scan of a private `/24`.
- **Detectors** turn events into findings with fixed rules. A decoy touch is
  suspicious by construction, so false positives stay near zero. Rapid,
  machine-paced touches are flagged as automated — the sign of a scanning agent.
- **The LLM only explains** a finding the detectors already made. It never
  decides and never invents facts. Any OpenAI-compatible endpoint works, hosted
  or local.
- **Actions** are left to you: picket detects and explains; it does not block.

## Run it

```sh
cargo run
```

Then open the address it prints (default `http://127.0.0.1:8787`). Copy
`config.example.toml` to `config.toml` to set decoy ports, a scan range, or your
LLM.

## What it can and cannot do

- It sees connections to its own decoys and, if you set `scan_cidr`, which ports
  answer on your network. A passive host cannot see other devices' traffic
  without sitting in the path, so picket does not try to.
- **macOS note:** a background (launchd) agent on macOS cannot reach other
  devices on the LAN — macOS Local Network Privacy blocks it, and a headless
  agent cannot grant the permission. So the active scan works only when picket
  runs from a Terminal that already has Local Network permission, or on Linux
  (a Raspberry Pi). The decoys work everywhere, because inbound connections are
  not restricted.
- It reports; it does not block. Blocking needs a device in the traffic path.
- Point it at a third-party LLM and finding summaries (device addresses, decoy
  details) leave your home. For privacy, use a local model.

## License

MIT.
