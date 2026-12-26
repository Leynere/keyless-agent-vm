# ADR 0001: Docker Sandboxes as the runtime

- **Status**: accepted on 2026-12-23
- **Decides**: [F1](../plan.md#f1-decision-runtime-docker-sandboxes-trial-multipass-fallback), D1's runtime and what `network.mode: open` means (D8)
- **Tested**: `sbx` 0.57.0 on Windows 11 Home, on 2026-12-22 and 2026-12-23, from the CLI's own standard account in its own session

## Context

The project needs a VM per sandbox, where an agent is root and runs Docker, with a single way out: this project's proxy, which holds every login. F1 tried Docker Sandboxes first, with Multipass as the fallback if a **must** failed.

## Decision

1. **Docker Sandboxes is the runtime.** Multipass was not tried, since it was only needed if a must failed. It stays the fallback.
2. **`sbx` refuses everything by default, and each sandbox may reach one address: its own port of this project's proxy.** `sbx`'s own proxy holds no login and is not a way out.
3. **`network.mode: open` goes through the proxy too.** `sbx`'s rules are the same in both modes; in open mode, the proxy lets everything through but my side.

## Results

"Passes" means tried and seen, with the limits given.

| Criterion | Result |
|---|---|
| **(must)** Installs | Passes: per user, no Docker Desktop, no admin right but to turn on the Windows Hypervisor Platform. A Docker account made for it. One workaround (below) |
| **(must)** Nothing of my machine shared | Passes: no host folder, a repo cloned inside, no SSH agent, no skills store, no MCP server registered. SSH forwarding and the skills store are on by default and were turned off. One file comes from the host, read-only: `/etc/resolv.conf` |
| **(must)** Full control | Passes: root, apt, Docker, and `mise install` of Terraform, kubectl, Helm, `task`, k3d and ansible-core in 11 s. k3d needs a workaround (below) |
| **(must)** Claude Code | Passes: login held by the proxy, the sandbox holding placeholders; use, renewal, remote control from claude.ai and the phone; no new sign-in after a reboot |
| **(must)** My proxy as the only way out | Passes: TCP, UDP and ping refused over IPv4 and IPv6, as root, and TCP from privileged containers too; the sandbox's own DNS server gives no answer for an outside name, whatever the record type; nothing gets out while the proxy is stopped |
| **(must)** Two sandboxes told apart | Passes: each reaches only its own port, also after a daemon restart and a reboot |
| **(must)** Nothing else of my side reachable | Passes: other loopback ports, the router and the other sandbox, over TCP and UDP, and file sharing over TCP. The UDP checks were repeated after a daemon restart but not after a reboot, the TCP ones after both. In open mode, `sbx`'s side is this same result; the proxy's refusals in that mode are built and tested in M3 |
| **(must)** Runs with no session open | Passes: built from one file with no step by hand, ready in 13 s, remote control running with nobody attached and back 13 s after being killed. The resolver with made-up addresses was not part of it, and was dropped on 2026-12-26 ([Network](../plan.md#network)) |
| Lifecycle | Create 4 s, start 0.2 s, stop and remove under a second; state kept across a stop, a daemon restart and a reboot; a terminal; files in; a `tar` stream out |
| Docker login | Not added to requests from inside: Docker Hub sees an anonymous pull |
| Terms and telemetry | [Docker's FAQ](https://docs.docker.com/ai/sandboxes/faq/) says the CLI and local sandboxes are free, commercial work included. The software is proprietary, and its public repo's licence file holds only a copyright line. Telemetry covers commands, not prompts or code, and can be turned off |

What a sandbox with 2 GB and 2 processors uses on the host:

| | Memory | Disk |
|---|---|---|
| Idle | about 740 MB | 9 MB |
| Claude Code waiting in remote control | about 1.1 GB | about 340 MB |

The processor stays near 0 in both cases, and `sbx`'s daemon takes 135 to 190 MB. Inside the VM, a one-node k3d cluster uses about 760 MB; its cost on the host was not measured.

## Options set aside

**`sbx`'s upstream proxy setting**, which would have kept the Claude login in `sbx`. It fails three times: an HTTPS request to an IPv6 address with no server name left directly ([#605](https://github.com/docker/sbx-releases/issues/605)); after a daemon restart, two sandboxes sent to two ports came in by the same one; with the setting removed, traffic left directly instead of being refused.

**Open mode as a direct way out.** In `sbx`, a deny rule always wins over an allow rule. Three sets of rules were tried:

| Rules | Internet | Its proxy port | My machine |
|---|---|---|---|
| All allowed, private and loopback addresses denied | Yes | **Closed** | Out of reach |
| Only public address ranges allowed | **No name resolves** | Yes | Out of reach |
| Public names and ranges allowed, private ranges denied | Only the name endings listed | Yes | **A loopback port reached**, by a TLS request claiming a public name that points to `127.0.0.1` |

**Lima and microsandbox**, looked at again on 2026-12-23: Lima 2.3.1 still calls its WSL2 driver experimental, and microsandbox 0.8.7 says it is beta software.

## Consequences

- **One way out in every mode**, all of it logged, and one set of `sbx` rules to check at each start.
- **Open mode has no direct connection**: no UDP, so no HTTP/3, and no ping. A tool that ignores the proxy settings needs one of its own, such as a `ProxyCommand` for SSH.
- **The proxy holds the Claude login** (F2, M4). `sbx`'s connections reach it from the host's loopback, so each sandbox keeps its own proxy password against the host's other programs.
- **The rule names `localhost:<port>`**: `sbx` matches `host.docker.internal:<port>` under that name ([#546](https://github.com/docker/sbx-releases/issues/546)), and a rule written with the other name never applies.
- **The CLI starts the sandboxes**: they stay stopped after a restart of `sbx`'s daemon, although the file asked for a restart. The file only prepares the VM; the CLI starts the agents after its self-test, as D2 says.
- **The self-test reads two commands**: `sbx inspect` for mounts, MCP servers and the network policy, `sbx settings get` for SSH forwarding and the skills store.
- **No systemd in the VM**: a script of the sandbox starts Claude Code again when it exits, as the trial's did.
- **`sbx` is pinned** and these checks run again at each new version: it is young, closed source, and changes often.

Workarounds to keep until fixed upstream:

- **Short temporary folder**: with a long profile path, `sbx` reaches its state through a link in `%TEMP%`; once that link was gone, a sandbox no longer started and had to be made again ([#916](https://github.com/docker/sbx-releases/issues/916)). `TEMP` and `TMP` of the CLI's account point to a folder of their own.
- **k3d**: `/dev/kmsg` cannot be opened in a sandbox ([#868](https://github.com/docker/sbx-releases/issues/868)), so k3d mounts `/dev/null` in its place. The cluster then no longer sees out-of-memory kills. A plain `k3d cluster create` fails, so the agent instructions must say so.

Not measured: another drive for the sandboxes (no documented setting on Windows), macOS and Linux.

For F2, seen during the trial and settled by [ADR 0002](0002-agents.md): remote control puts real secrets in the VM (a trusted device's token, its connection's key and a session token), and a remote session gets MCP servers from Anthropic's side, one of which offers tools to create sessions and triggers on the account.
