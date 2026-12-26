# keyless-agent-vm: plan

Project name: `keyless-agent-vm` (D5). Design first noted on 2026-12-16 and **reframed on 2026-12-18**: a sandbox VM where agents have full control, not tied to a project, instead of throwaway containers per project. This file holds the design and the work.

**How to use it**: each stage is a milestone and each entry an issue, with its text as the issue body; stage 2's issues are filed only from the ADRs of F1 to F3, which may rewrite them.

**Conventions**
- Every issue ends with a **verifiable done criterion** (a command, a test, an observable result).
- Entries marked **Decision** produce a short ADR in `docs/adr/` (context, options, choice, consequences).
- Suggested labels: `runtime`, `identity`, `agent`, `cli`, `ci`, `security`, `docs`, `decision`.
- Effort is given in days, only to compare and order the work.
- Nothing paid beyond the Claude plan (D14): free tiers and free alternatives otherwise, anything else flagged first.
- Once an entry becomes an issue, its links to this file's sections become absolute links to `…/blob/main/docs/plan.md#…` (a relative link in an issue body resolves against the issue's own URL).

## Why now

Coding agents should not run with their user's keys: a sandbox gives them a machine and identities of their own. Its first user is this project itself ([M7](#m7-acceptance)).

Until a sandbox works end to end (M6), this project is built the usual way, with Claude Code running as my user: accepted for the bootstrap. As long as it runs as my user (until M7), that agent reads no issue, comment or pull request written by anyone else, Dependabot's included, since it holds my keys. The CLI's own account of my machine (D13) exists from F0: the trials and stage 2 run under it, with builds I make from my own branches. From M7 on, the project is developed in its own sandboxes, and that account runs only release binaries CI built from a tag of mine, checked against their attestation.

## The need

A **sandbox** where agents have **full control**: root, install anything, run Docker. It is **not tied to a project**: agents clone and work on whatever repos its identities allow.

- **Dedicated credentials for every tool that needs them** (`gh`, OVH, Cloudflare, `kubectl`…): accounts with minimal rights, created for the sandbox and revoked when it is destroyed, never my own accounts.
- **Terminal access** to the sandbox from my machine.
- **Agents ready on start**: Claude Code already running with **remote control** on, so I can drive it from claude.ai or the phone. Codex and other agents later.
- **Long-lived but disposable**: it keeps its state between uses, is destroyed and rebuilt in one command, and several can run side by side.
- **Usable on any computer**: Windows (Home included), macOS, Linux.
- **For my own use**, public and shared as is (D4). If an existing tool does it all, the repo becomes my configuration of it.

## What changed on 2026-12-18

The first design (same morning) ran one throwaway container per project, held the credentials in an egress proxy so the agent could use them without reading them, and filtered traffic by host, method and path. With full control as the goal:

- **The boundary is a VM, not a container**: an agent with root breaks out of a container, and on Docker Desktop that lands it in a VM that mounts my Windows drives. (Docker Sandboxes is not concerned: since January 2026 it runs each sandbox as a microVM.)
- **The safety comes from the identities, not the walls**: the agent can read everything inside, so the limits are what the sandbox's accounts may do, plus the rulesets on `main`.
- **Dropped**: the per-project manifest in the repo, my own egress proxy with credential injection and path allow-list (a proxy came back on 2026-12-19: every identity and the restricted network go through it, with no general path rule: D8, D9), a Kubernetes runtime (full control needs a VM; set aside on 2026-12-18).
- **Gained**: Docker runs inside the sandbox, so a repo's container tests (a local k3d or kind cluster, Molecule) can run there; no Docker Desktop needed on the host.

Later the same day, after a survey of candidates ([What already exists](#what-already-exists)): **Docker Sandboxes comes back as the first trial**. It covers the VM, Docker inside, ready agents, and keeps the Claude login and the secrets outside the sandbox; Multipass is the fallback.

## What already exists

Research of 2026-12-16, redone on 2026-12-18 for the reframed need; the egress proxies on 2026-12-21, at the end of this section. Facts as read in the projects' docs that day; the trials check them on my PC.

**Shortlist**

| Rank | Candidate | Role | Why |
|---|---|---|---|
| 1 | **Docker Sandboxes** (`sbx`) | Everything but the identities | Most complete; young and Docker's product |
| 2 | **Multipass** | The VM, the rest built by this project | Stable on Windows Home, open source, cloud-init |
| 3 | **Lima** | Alternative to Multipass | Better on macOS; experimental on Windows |
| Watch | microsandbox | Open-source counterpart of Docker Sandboxes | Promising, too early |
| Side option | GitHub Codespaces | Trying the idea with nothing to install | Quotas, idle stop, GitHub's runtime |

**Docker Sandboxes** ([docs](https://docs.docker.com/ai/sandboxes/), [architecture](https://www.docker.com/blog/why-microvms-the-architecture-behind-docker-sandboxes/)). Docker's product for coding agents; since January 2026 a standalone CLI (`sbx`), no Docker Desktop needed.
- **A microVM per sandbox** on each OS's own hypervisor: Windows 11 with the Windows Hypervisor Platform (Home to confirm), macOS 14+ on Apple Silicon, Linux with KVM (not every distribution supported).
- **Its own Docker daemon** in each sandbox, no access to the host's.
- **Agents ready** (Claude Code, Codex, others). With a Claude subscription, `/login` inside the sandbox keeps **the session token on the host, never in the sandbox**.
- **Secrets** in the OS keychain, **added to requests by a proxy**: the agent uses them without seeing them.
- **Network**: presets (Open, Balanced, Locked Down), allow and deny rules per host, and for local sandboxes per HTTP method and path (docs read on 2026-12-19).
- **Lifecycle**: named sandboxes, several side by side, state kept across stop and start.
- **Cost**: local sandboxes free with a Docker account; cloud sandboxes and organization policies paid.
- **To check**: running with no host folder, which its docs describe as a mountless sandbox (a shared folder is the danger: an agent writing its `.git/` runs code as me at my next `git` command); what it shares by default, since its docs of 2026-12-19 say SSH agent forwarding is on and a skills store is shared with the host; remote control with the login kept outside; versions around 0.45, so a moving target; Docker's terms and a Docker account.

**Multipass** ([drivers](https://documentation.ubuntu.com/multipass/latest/explanation/driver), [1.17 notes](https://canonical.com/multipass/docs/stable/reference/release-notes/1.17.0/)). Canonical's tool for Ubuntu (and Debian, Fedora) VMs, open source, since 2018.
- **Windows**: since 1.17 (October 2026), a default driver on the Windows Host Compute System that works on **every edition, Home included**; the Hyper-V and VirtualBox drivers are being phased out. **macOS**: QEMU (Apple's framework in preview). **Linux**: QEMU or LXD.
- `launch --cloud-init`, CPU, RAM and disk per VM, stop, start, suspend, snapshots, `exec`, `shell`, several named VMs.
- Trap: the default "primary" VM mounts my home folder; named VMs mount nothing unless asked.
- Nothing for agents: agents, credentials and network log are this project's work.

**Lima** ([CNCF blog](https://cncf.io/blog/2026/11/08/lima-v2-3-native-on-windows-vmnet-on-linux-and-menu-tui)). CNCF project, Apache-2.0, mature on macOS and Linux; its maintainer presents it for running AI tools in a VM. On Windows, the WSL2 driver and the native driver of v2.3 (November 2026, Windows 11 x86 only) are both experimental. Mounts my home folder read-only by default, to turn off.

**microsandbox** ([repo](https://github.com/superradcompany/microsandbox)). Open source, microVMs through libkrun, on macOS (Apple Silicon), Linux (KVM) and Windows (Windows Hypervisor Platform). Its README says it is at an early stage, and it looks aimed at an SDK more than at long-lived sandboxes.

**GitHub Codespaces**. A VM per codespace, root and Docker inside, reachable from any browser. 120 core-hours a month free (about 60 h on 2 cores), stopped after 30 minutes idle by default, GitHub's runtime, built-in token acting as me (the bot's token can be set as a Codespaces secret instead).

**Coder** ([docs](https://coder.com/docs)). Free and open source (AGPL), self-hosted, workspaces from Terraform (Docker, VMs, Kubernetes). Agent Boundaries (a network filter per agent process, deep integration paid) and Coder Agents (beta, May 2026). Needs a server, and uses my GitHub account by default. Too heavy for me alone; a serious answer for a **team**.

**Ruled out**
- Vagrant + VirtualBox: BSL licence since 2023, VirtualBox slow next to WSL2, dropped by Multipass itself.
- DevPod: official development stalled since late 2025, a community fork carries on.
- Kata Containers: VMs per pod for Linux servers with KVM; only for a Kubernetes runtime.
- A dedicated WSL distro (one kernel for all distros), Windows Sandbox (Pro, Windows guest), Apple `container` and OrbStack (macOS only), Claude Code's and Codex's built-in sandboxes (they limit a process, no full control).
- Cloud sandboxes (E2B, Daytona, Modal, Vercel Sandbox, Docker's cloud sandboxes): paid beyond free credits, not my runtime.

**Per-sandbox limited identities are rarer**: [garth](https://github.com/ealt/garth) (short GitHub App token per agent), [alcove](https://github.com/bmbouter/alcove) (ephemeral container per task, transcript), Vercel's Open Agents (tied to their platform). The Agyn paper (arXiv 2605.27575) states that no platform covers everything.

**Not found**: a tool that combines a VM on any OS, agents already under remote control, and dedicated identities created and revoked with the sandbox. If Docker Sandboxes passes F1, this project becomes a thin layer over it: the identities and the proxy that holds them, the agents under remote control, one config per sandbox.

**Egress proxies** (2026-12-21, for [the proxy](#the-proxy); none tried yet). About twenty proxies built for agent sandboxes now add the real credential on the host while the sandbox holds a placeholder. None does what this one must: none of those that add credentials publishes a Windows build, none limits GitHub writes per repo (a branch prefix, node ids looked up, edits only on what the bot wrote), and none checks bodies against literal values and stops the sandbox until `resume`. Read for their designs, not used:
- [iron-proxy](https://github.com/paradigmxyz/iron-proxy) (Go, Apache-2.0, v0.65.0): the most built in: a token swap that refuses a credentialed host's requests without the proxy's token, OAuth2, SigV4, a header allow-list, a gRPC hook that gets each request with its body. Linux and macOS builds only, no OS keychain, GitHub writes left to an LLM judge, and a body past 1 MiB is cut short for its checks but sent in full.
- [Anthropic's `srt proxy`](https://github.com/anthropics/sandbox-runtime/blob/main/docs/srt-proxy.md) (TypeScript): the closest design: every CONNECT decrypted, the TLS server name and the Host header tied to the CONNECT target, the client's login headers stripped, private addresses and the host's own refused before it dials the address it checked, every decision left to a separate program. No authentication on its listener; Windows not documented for this mode.
- [pipelock](https://github.com/pipelab-org/pipelock) (Go, Windows builds, an ELv2 part): a file of literal secrets with exemptions per domain, GraphQL and push-repo rules, a kill switch. It adds no credential, its GitHub rules allow by default, its branch list is "reserved, not yet enforced", and the kill switch is manual.
- [ghp](https://goodtune.github.io/ghp/) (docs only: its source repo answers 404 and no licence is stated): the closest GitHub rules: REST refused unless listed, GraphQL parsed with `gqlparser` and tied to repos, pushes limited to branch prefixes. It refuses every mutation and has no rule on authors.
- [FINOS GitProxy](https://git-proxy.finos.org/) checks pushes (literals, gitleaks) but neither branch names nor the API, and the token stays with the client.
- General-purpose proxies: mitmproxy runs on Windows with HTTP/2, but every rule would be a Python addon and each sandbox its own process; kept as a tool to look at what a tool sends, or to replay `gh` and `git` traffic against draft rules. Envoy (no Windows support since 2023), Squid (no HTTP/2), Smokescreen and Caddy's forward proxy (no usable interception) are ruled out.
- Proxies tied to their own runtime (matchlock, Gondolin, nono, microsandbox, OpenShell, Leash and others) cannot sit in front of a Multipass VM. Infisical Agent Vault has the same strip-and-add model, but no Windows build, and Infisical no longer recommends it.
- GitHub's own controls, for the App comparison once collaborator mode comes back (D15): a GitHub App token made per sandbox for its repos and a few permissions would have GitHub refuse the other repos, creating repos, forks and gists, workflow runs and commit statuses. The branch prefix, edits by author, releases, `repository_dispatch`, merging and the forbidden values would stay in the proxy, and in fork mode (classic token) every rule does. Custom secret-scanning patterns and push rulesets need a paid plan.

## Decisions

| # | Question | Decision |
|---|---|---|
| D1 | Runtime | **A VM, never a container.** **Docker Sandboxes** (decided on 2026-12-23 from F1's trial, [ADR 0001](adr/0001-runtime.md)); **Multipass** stays the fallback (Windows including Home since 1.17, macOS, Linux), the sandbox then described in **cloud-init**, which most clouds also accept. |
| D2 | Agents' logins | Interactive at `create`; **kept outside the VM**, held by the proxy (Claude Code's: settled by F2, [ADR 0002](adr/0002-agents.md)). Permission prompts off by default in a sandbox (decided on 2026-12-26). Claude Code runs in **remote-control server mode** in `tmux`, started by the CLI once the self-test passes, never at boot (changed on 2026-12-19). Only the agents listed in the config are installed (2026-12-19). **Codex postponed** (decided on 2026-12-18): Claude Code only until the MVP is done, Codex with the other agents [later](#later). |
| D3 | Language | **Go**: one binary for Windows, macOS and Linux. |
| D4 | Visibility | **Public from F0** (changed on 2026-12-19, replacing "private until the trials and the threat model are done"): on GitHub Free, only a public repo gets rulesets, environments with required reviewers, Actions minutes free on every OS, code scanning and private vulnerability reporting. So my forbidden-values hook and gitleaks are in place before the first push, the plan is reread once before it, the trials' write-ups use placeholders from the start, and the README says it is built for my own use and shared as is, with no support promised (decided on 2026-12-19: a personal tool and a showcase, not a product), at an early stage with nothing to use yet. |
| D5 | Name | **`keyless-agent-vm`** (chosen on 2026-12-19), also the CLI's command: VMs where AI agents have full control while holding no key, every identity's login staying in the proxy outside (D9). A personal tool and a showcase rather than a product, so a name that says what it does rather than a brand; `agentvm` and `agent-vm` are taken by other agent sandboxes. |
| D6 | Infrastructure identities | **OVH and Cloudflare right after the MVP, Kubernetes once a cluster of mine exists, all read-only** (I1 to I3): agents read and run `plan`, every change goes through me. `gcloud` moved to later: no current project needs it. Only GitHub writes (confirmed on 2026-12-19); write access on another identity is for [later](#later). |
| D7 | Scope and lifetime | **Not tied to a project. Long-lived, rebuilt in one command, several side by side.** |
| D8 | Network | **Restricted by default** (decided on 2026-12-19, replacing "open, logged"): the proxy is the only way out; the agent reads anywhere (GET, HEAD) but never toward my machine or my local network, my public addresses included, and writes only to the write identities' hosts, the agents' providers and the hosts listed per sandbox (there, `git`'s fetch only, unless an entry is marked `any: true`), every write and URL checked against the forbidden values, the agents' providers aside (decided on 2026-12-19); logged by the proxy, outside the VM. `network.mode: open` per sandbox, through the proxy too (changed on 2026-12-23, [Network](#network)). |
| D9 | Credentials | **No identity inside the VM** (decided on 2026-12-19): every identity, read-only ones included, is held by a proxy outside the VM, which adds it only to requests for its service and strips any login sent from inside, whatever its form; the VM holds at most placeholders, so a copy is useless and it dies with the sandbox. Dedicated, minimal rights, one set per sandbox, revoked at `destroy`. The proxy is this project's, run by the CLI, with either runtime: Docker Sandboxes' own works by host, method and path, so it can neither parse GitHub's GraphQL nor check writes against the forbidden values (decided on 2026-12-19); with Docker Sandboxes, its network rules leave each sandbox a single way out, its own port of this proxy, which holds the Claude login too (changed on 2026-12-22, from F1's trial: [The proxy](#the-proxy)). |
| D10 | GitHub identity | A **bot account**, which fork mode needs anyway; a **GitHub App** is compared for the repos where the bot would be a collaborator (tokens limited to chosen repos, renewed every hour, no manual step) once collaborator mode comes back after the MVP, and built only if it clearly wins (decided on 2026-12-19; moved out of F3 on 2026-12-21, D15). It never joins another organization, such as a company's ([Later](#later)). On a public repo, it can also work **from its own fork, with no role on the repo** (decided on 2026-12-19, [Fork mode](#fork-mode)); only a bot account can, since a GitHub App cannot own a fork. **This project's own repo works that way too** (decided on 2026-12-19): the bot has no role on it. |
| D11 | Password manager | **Bitwarden, a free account of its own** that holds only what the CLI uses, the identity-making credentials, never my own password manager: from M7 agents write this CLI, which unlocks it. **The bot's password and recovery codes stay in my password manager** (decided on 2026-12-19; recovery codes rather than its 2FA secret since 2026-12-20): the CLI never needs them, and with both a bad CLI change would take over the bot. Read with Bitwarden's CLI (`bw`), free. |
| D12 | Use at a company | **Postponed** (decided on 2026-12-19): personal use only for now. What is already decided for it is in [Later](#later). |
| D13 | My machine's side | **The CLI, the proxy and their secrets under a separate standard account of my machine**, with none of my keys, created in F0, used in its own Windows session by switching user, never with `runas` on my desktop nor through OpenSSH; files cross between it and my account only through one-way shared folders; from M7 on, only binaries CI built from a tag of mine run there, downloaded, checked against their attestation and installed by one script run from my admin account, and agent-written code never runs under my own account (decided on 2026-12-19, [Isolation](#isolation)). |
| D14 | Claude account | **For now, an organization account I am allowed to use for this; a personal account once that ends** (changed on 2026-12-19, replacing "a personal Pro or Max account, still to create"; kept on 2026-12-26, F2 having shown that the proxy confines the login, [ADR 0002](adr/0002-agents.md)). Its connectors and GitHub connection removed where I can, the organization's own asked about with its admin (on 2026-12-20), any that remain left to the proxy's refusals below; I never put a repo or data of that organization in a sandbox, and the proxy's refusals below keep a sandbox from pulling them in. Since root undoes any setting inside the VM, the proxy adds the login only on the hosts and paths that Claude Code's own work and remote control use, measured in F2, and refuses Anthropic's other paths (connectors, cloud sessions, the list of my other sessions, the account's skills and plugins): a must of F2 for this account. It needs the login held outside the VM (by the proxy, with its refresh): a login inside the VM counts as one that cannot be confined. The organization's own Claude Code policy, if its admin sets one, replaces the sandbox's managed settings file, so F2 reads the source in force and the settings that matter are also written where they still apply ([Agents](#agents-terminal-and-remote-control)). Remote control needs Claude Code's telemetry and error reporting left on (found in F0, on 2026-12-20, [Adapters](#adapters)), so an organization requiring trusted devices no longer forces the fallback; if turning cloud sessions off for my seat also turns remote control off, they stay on and the proxy's refusal carries it. The fallback: a personal account, created on the free plan and moved to Pro for the trials (Claude Code and remote control need a paid plan), then F2's account checks run again (about 0.25 d, outside the totals). My own Claude Code sessions refuse messages from my other sessions ([Agents](#agents-terminal-and-remote-control)). |
| D15 | The MVP's GitHub and header rules | **Lighter in the MVP, the full rules kept for later** (decided on 2026-12-21, after the egress-proxy research: no existing proxy has them, and the MVP's repos are all public). **Fork mode only**: in the MVP the bot is a collaborator nowhere and can see no private repo (`create` and each `start` check it), so GitHub itself refuses its pushes to the upstreams, its edits of what others wrote, its merges and an approval of its that counts; collaborator mode, with its rulesets, its author lookups, private repos and the GitHub App comparison, waits in [Later](#later). **GraphQL writes refused** but `createPullRequest`, on an upstream only, so `gh pr create` works; the other writes go through the REST API (`gh api`), where the repo is in the path; queries pass, since the bot can read only public repos. **Headers on reads capped, not listed**: on a read, every header passes within the total cap and is checked against the forbidden values; allow-lists stay on the identities' hosts, the agents' providers and `network.write`. The full rules stay described in [The proxy](#the-proxy), marked "after the MVP", and come back with collaborator mode. |

## Work process

Decided on 2026-12-18: **everything as code, read-only on every service except GitHub**. The agent writes code and opens pull requests; I review and merge; **GitHub Actions applies, after my approval**. The agent never holds a write right outside GitHub.

```
sandbox: code, local tests (k3d, Molecule), read-only plan
   → pull request (bot) → CI: lint, policy checks, plan posted on the pull request
   → my review and merge → apply workflow waits for my approval → apply from main
```

Four conditions, without which the agent gets around "no rights" through GitHub:

1. **The bot can start workflows**: Write access allows a `workflow_dispatch`, apply included; removing the `workflow` scope does not stop it. The block is the **environment** holding the write credentials: **me as required reviewer** (never the bot), **deployments from `main` only**, write credentials stored **only** there, never at repo level.
2. **Pull request workflows run code the agent wrote** (the `Taskfile`, scripts, Terraform's `external` data sources), and a pull request from a branch of the same repo gets the repo's secrets. So the `plan` on pull requests uses **the same read-only credentials as the agent**, and **the Terraform state holds no secret**.
3. **My review is the security boundary**: everything merged to `main` gets applied. A harmful change slipped into a large IaC diff by a prompt injection is the main residual risk. Against it: the `plan` posted on the pull request (I review the effect, not just the code; since agent-written code produces it, the apply job shows its own plan from `main` before my approval), policy checks in CI (checkov or conftest for Terraform, Kyverno for Kubernetes), small pull requests, `CODEOWNERS` on sensitive paths. GitHub's own settings (rulesets, environments) stay manual, or in their own workflow behind my approval.
4. **CI holds no key to my servers or clusters**: what runs there pulls from `main` itself, and applies only commits I merged and signed. Only the OVH and Cloudflare Terraform applies from CI, with the credentials in the protected environment (OIDC support on their side to check).

**Private repos on GitHub Free** have neither environments with required reviewers nor rulesets: conditions 1 and 3 cannot be enforced there. While a repo is private, its `apply` stays on my machine; the full process starts when it goes public.

**Outside the code**:
- **Testing before the merge**: no write right anywhere, but Docker in the sandbox: Kubernetes manifests on a local k3d cluster, Ansible roles against a local container (Molecule), then the read-only `plan`.
- **Bootstrap, once and by hand**: the bot account, the identity-making credentials, CI's credentials and environments.
- **Break-glass**: a path from my machine when CI or GitHub is down.

What each repo sets up on its own side belongs to that repo, not to this project: its apply environment, the `plan` posted on its pull requests, its policy checks, and deployers that apply only commits I signed.

## Design

### Principles

- **Don't rebuild the isolation.** Docker Sandboxes or Multipass (or a cloud VM) does it; the project's own value is the identities, the agents ready under remote control, and one command to create and destroy on any OS.
- **The config and the agents' setup live outside the sandbox**: in the configs folder on my machine (my clone of a private config repo), read-only for the CLI's account ([Isolation](#isolation)), never inside the VM, so an agent cannot widen the rights or change the setup of the next rebuild.
- **No credential inside the sandbox**: every identity is added from outside by [the proxy](#the-proxy) (D9), which is also the sandbox's only way out ([Network](#network), D8).
- **Adapters for each moving part**: runtime, agent, identity and secret store, each filling the contract of its kind; the core holds no code specific to a service ([Adapters](#adapters)).

### Adapters

Decided on 2026-12-19. The core is the same for every service: the config, the lifecycle and its manifest, `cp` and its checks, [the proxy](#the-proxy) and the [restricted network](#network), the transcripts and logs collected at `destroy`. Everything specific to a service sits in an adapter of one of four kinds, so a new service needs a new adapter and no change to the core. Adapters are the entry point for contributors: one good first issue per missing adapter (M8).

**Runtime** (Docker Sandboxes or Multipass, F1; cloud VMs later):
- create a VM with the base and the config's resources; stop, start, delete; list with its state;
- a terminal into it, a way to run a command in it with its output streamed back, a file copy into it (out of it, the CLI reads a stream itself: [File transfer](#file-transfer));
- nothing from my machine inside: no mount, no host socket, no SSH agent forwarding, no store shared with my machine or with other sandboxes (Docker Sandboxes forwards the SSH agent and shares a skills store by default: both turned off);
- the network: the VM's direct traffic blocked from outside it, all but the proxy's port, IPv6 included, so my machine, my local network and the other sandboxes are out of reach, even where sandboxes share a virtual switch ([Network](#network));
- where the runtime has its own proxy (Docker Sandboxes), it holds no login and gives no way out: the runtime's network rules let each sandbox reach only its own port of the CLI's proxy (changed on 2026-12-22, F1);
- what it shares with the VM (mounts, SSH agent forwarding, shared stores) and where it sends the VM's traffic, read from outside the VM through its own commands, for the self-test ([Lifecycle](#lifecycle));
- says what it cannot do, so `create` refuses a config it cannot honor;
- its version pinned and its automatic updates off, since an update can change what it shares (the self-test of [Lifecycle](#lifecycle) catches it).

**Agent** (Claude Code; Codex, then Gemini, [later](#later)):
- installed at a pinned version, only if listed in `agents:`, its own updater off (Claude Code: `DISABLE_UPDATES` in the managed `env`), since an update changes what F2 measured;
- its login: interactive at `create`, kept outside the VM where the runtime or the proxy can (F2), logged out at `destroy`, its revocation known;
- started by the CLI in its `tmux` window once the self-test passes, never at boot, under remote control where the agent has it, and started again when it exits;
- the hosts it calls, the headers its requests need (Claude Code's `anthropic-version`, for one), and every login scheme they accept (an API key header as well as its own login), so the restricted network lets it write there, the proxy passes those headers and the proxy strips any login sent from inside and adds the sandbox's own; otherwise it says it cannot, and the threat model says so; its telemetry and error reporting turned off where what the sandbox needs still works; otherwise left on in the agent, the proxy passing only the calls the agent cannot work without and refusing the rest where the agent tolerates it. For Claude Code, each of `DISABLE_TELEMETRY`, `DISABLE_ERROR_REPORTING` and `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` turns remote control off, since remote control needs feature-flag evaluation (found in F0, on 2026-12-20, with Claude Code 2.1.353): none is set, and the proxy passes the feature-flag calls, on Anthropic's own host, and refuses the uploads: remote control works without them (F2, [ADR 0002](adr/0002-agents.md)). Those flags pass with the agent's own client key only, so an attacker's key cannot send data to the attacker's own project; the forbidden-values check covers them, only the providers' own API hosts being exempt; the threat model says so;
- the tools it runs on its provider's servers (connectors, web search or fetch), which reach the internet whatever the sandbox's network: listed, and turned off where possible;
- what else its login opens on its provider's side, beyond the agent's own work (Claude Code's cloud sessions, its messages to my other sessions, the skills and plugins it downloads from the account): listed, closed by the agent's own settings where it has them, and by the hosts and paths its own work needs, so the proxy adds its login only there and refuses the rest where they can be told apart; what stays open goes in the threat model;
- where its transcripts are, collected at `destroy`, and the file it reads for a repo's instructions (`CLAUDE.md`, `AGENTS.md`);
- its user-level setup ([Agents' setup](#agents-setup)): where each part of the folder goes, the schema of its entry in the config, its user-level instructions file, and its login files, which the CLI refuses to copy;
- its security settings, written where the agent ranks them above the user's (Claude Code's managed settings), never taken from my folder, and checked as the agent applies them, since a source it ranks higher can replace them (an organization's own policy, [Agents](#agents-terminal-and-remote-control));
- its permission modes, and which of them work under remote control.

**Identity** (GitHub; Cloudflare, OVH, Kubernetes read-only; GCP later):
- a credential per sandbox at `create`, made with the identity-making credentials from the secret store, or a guided manual step where the service has no API (GitHub's classic token); revoked at `destroy`;
- the smallest scope the service allows, an expiry where it allows one; read-only by default, `access: write` only where the adapter supports it, under [Write identities](#write-identities);
- held by the proxy, never in the VM: the adapter gives the proxy its hosts, its login scheme (a header, OAuth2 tokens to renew, or a signature on each request, as S3 storage uses), **every other way its service accepts a login** (other headers, cookies, query parameters), which the proxy strips from requests sent from inside, the headers its requests need, for a write identity the writes its work needs, the only ones the proxy lets through ([The proxy](#the-proxy)), and, for a read-only identity, the read endpoints that use POST (a GraphQL API); where a sandbox is limited to some of the service's resources (GitHub's repos), how a request is tied to one, so the proxy adds the credential only for the sandbox's own; the VM's tools get placeholders, which the adapter checks they accept;
- its tool installed with it (`gh`, `kubectl`), absent without it;
- its actions read back at `destroy`: the proxy's log of its requests (paths included on the identities' hosts), and the service's own log of them where it keeps one that can be read.

**Secret store** (Bitwarden, D11; other free managers later): holds the identity-making credentials, long-lived. The per-sandbox credentials the proxy adds live in the OS keychain of the CLI's account ([Isolation](#isolation)), handled by the core.
- a separate account or vault holding only what the CLI uses, never my own password manager;
- unlocked interactively at `create`, `destroy`, and `start` when a renewal needs it; the session only in the CLI's process, never in my shell, a file or a sandbox; never a local API server;
- one item fetched when needed, never written to disk;
- its CLI on its own data folder where it has one, so it only knows that vault.

### Sandbox config

Sketch, settled in F4 ([the schema](../schema/sandbox.schema.json), [an example](../examples/dev.yaml)):

```yaml
# <name>.yaml in the configs folder (Isolation), one per sandbox: `create <name>` reads it
version: 1
name: dev
runtime: docker-sandboxes       # multipass and cloud VMs later
resources: { cpus: 2, memory: 6G, disk: 30G }   # Docker work (k3d, kind); agent only: 3G, 20G (Size and host)
agents:                         # only these are installed; codex later
  claude-code:
    config: <folder on my machine>   # optional: my setup for this agent (Agents' setup)
instructions: <file on my machine>   # optional: shared rules, in every agent's user instructions
lifetime: 30d                   # the identities expire after this; each start renews them, GitHub's token aside (Lifecycle)
# no tool or repo list: the agent clones what it works on and installs what each repo asks for (Tools)
network:                        # restricted by default (D8): reads anywhere, writes only to the write identities' hosts
  write: []                     # [{ host: <host> }]: other hosts that take a POST, git's fetch only (another forge's `git clone`)
  # write: [{ host: <host>, any: true }]   # POST (and DELETE for older MCP servers) there, with MCP's headers: a remote MCP server with no login, a way out (Network)
  # unreadable: allow           # lets through uploads the forbidden-values check cannot read (binary files, archives)
  # mode: open                  # the proxy lets everything through but my side
identities:                     # all held by the proxy, none in the VM (D9)
  github:                       # the only write identity (F3)
    account: bot
    repos: [<owner>/<repo>]     # required: the only repos this sandbox reaches, enforced at the proxy; the upstreams and the bot's forks of them count as listed
    upstreams: [<owner>/<repo>] # public repos it works on from its own fork, with no role there (Fork mode)
  cloudflare: { zones: [<zone>], access: read }                  # I1
  ovh: { access: read }                                          # I2
  # state: { access: read }                                      # I1: the Terraform state's backend, if plan runs in a sandbox
  # kubernetes: { access: read }                                 # I3, once a cluster exists: the view role
```

Each agent adapter brings the schema of its own entry, so an option of one agent is refused under another.

The CLI's own settings sit next to the configs, in `settings.yaml`: the `age` public key that encrypts the transcripts, the path of the forbidden-values list, and the shared folders ([Isolation](#isolation)). The format settled in F4 is in `schema/` and `examples/`; an entry of `network.write` is always written `{ host: <host> }`, with `any: true` if it needs it.

**The forbidden-values list** (where it lives, settled on 2026-12-19): one file in the configs folder, git-ignored so it is never committed to the config repo, read by my own git hook and by the CLI's account, never by a sandbox, never in a repo the bot reaches. Each entry is a value and the services it identifies, toward which it is not checked ([The proxy](#the-proxy)).

### Tools

Decided on 2026-12-18, simplified on 2026-12-19: **a minimal base, the agent does the rest**.

- **The base, the same in every sandbox**: Docker, `git` and `tmux`, in the image (M1), all set to go through [the proxy](#the-proxy) and trust its certificate. **Only the configured agents** are installed on top (`agents:`, decided on 2026-12-19; Claude Code for now, Codex [later](#later)), and each identity's tools only with that identity (`gh` with GitHub, `kubectl` with Kubernetes: [Identities](#identities)). Nothing per repo: no repo list in the config, nothing cloned or installed at `create`.
- **The agent sets up what it works on**: it clones the repo into `~/work` with the bot's identity and follows the repo's own docs. A repo that pins its tools in `.mise.toml` (as this project does, F4, its CI installing from the same file): the agent installs mise, trusts the file, runs `mise install`, then the repo's setup command (such as `task setup`, which may also install pre-commit hooks: fine, since only the sandbox's git commits to that clone).
- **A tool installed outside the repo's files** is lost at `rebuild` and nobody else gets it. So each repo's agent instructions (`CLAUDE.md` or `AGENTS.md`) say: a tool you need goes into `.mise.toml`, in the pull request, where I review it; a system package mise does not cover (an apt library) goes in the repo's setup command. No Ansible per repo: Ansible stays for servers.
- **GitHub API limit**: mise finds releases through the GitHub API, 60 requests an hour without a token. In a sandbox with a GitHub identity, the bot's token lifts it: the proxy adds it to reads of a public repo's releases and tags, listed in `github.repos` or not ([The proxy](#the-proxy)). Without one, every sandbox shares the 60 requests, since all of them leave from my public IP.
- **Repo code runs only inside**: `mise trust` and setup commands run code from the repo, inside the sandbox where the agent is root anyway. On my machine, the only code of this project that runs is the CLI, under its own account: builds I make from my own branches until M7, then binaries CI built from a tag of mine; in my own clones, no repo code runs at all ([Isolation](#isolation)).

### Lifecycle

- `create <name>`: VM from `<name>.yaml` (cloud-init, or the runtime's template), refused if the runtime cannot honor the config, or while the bot can see a private repo or has a role on any repo but its own forks (D15); identities created and handed to the proxy, agents' logins (interactive), the agents' setup copied in, the self-test, then the agents started.
- `shell <name>`: a terminal in the VM. `attach <name>`: the agents' `tmux` session.
- `stop` and `start`: the VM keeps its disk, so the state survives; `start` checks again that the bot sees no private repo and has no role but on its own forks (D15), copies the agents' setup, runs the self-test, then starts the agents, which never start at boot: a VM restarted from inside, or by the runtime, comes back with them stopped until the next `start` (root can still start them, but gains nothing it did not have). [The proxy](#the-proxy) runs on my machine only while the sandbox does: `start` starts both, after a reboot of my machine too, and renews the identities to now plus the config's `lifetime`, unlocking Bitwarden when a renewal needs an identity-making credential (Cloudflare, Kubernetes); the GitHub token, which no API renews, is replaced near its expiry through the same manual step as at `create`. A sandbox that runs past its `lifetime` without a `start` loses its identities until the next one.
- `destroy <name>`: refuses while work is unpushed in `~/work` (a clone with uncommitted changes, stashes or commits missing from its remote) unless `--force`; looks a first time while the agents work, so that a refusal does not disturb them, then again once the VM was stopped and started without them, since they write until then (decided on 2026-12-25); stops the proxy first, so the VM can use no identity while it works (the CLI's own checks of the fork and of the services' logs use them directly); collects the agents' transcripts and the proxy's log through `cp`'s checks on the way out (regular files only, names normalized, a size cap), encrypted with `age` to my public key, into the quarantine folder; in fork mode, checks that no deploy key, webhook or collaborator was added to the bot's fork and that its Actions are still off; revokes the identities, waiting for me on a manual step (GitHub's classic token) until the service refuses the credential; deletes the VM last, and not at all if the collection failed (unless `--force`).
- `rebuild <name>`: `destroy` then `create` with the same config, for example after a doubt about the sandbox or to rotate its credentials. After a doubt, `rebuild --purge` also deletes the branches the sandbox pushed (all under `bot/<name>-<id>/`, a new id at each `create`, [The proxy](#the-proxy)) on the repos and forks of its `github.repos`, and closes their pull requests, after listing them for me and before the old token is revoked, so an injection left in a branch does not come back in the next sandbox.
- `cp`: copy files between my machine and a sandbox, both ways ([File transfer](#file-transfer)).
- `resume <name>`: lifts the stop that a forbidden value found by the proxy puts on the sandbox's traffic, once I have read the log ([The proxy](#the-proxy)).
- `list`: the sandboxes and their state, and anything a failed `destroy` left behind.
- **Self-test** at `create` and at each `start`, before the CLI starts the agents (decided on 2026-12-19); its part through the runtime's commands runs again before each terminal and `cp`, since the VM may have been restarted without the CLI: through the runtime's own commands, no mount, no SSH agent forwarding and no shared store; through the proxy, a GET to a reserved name that the CLI's proxy answers itself ([The proxy](#the-proxy)), carrying a value made for this test, which the proxy must have seen from this sandbox (so the traffic does reach it, by no other path), a POST off the write list and a GET to my machine refused; from outside, the restricted network's rule (Multipass) or the sandbox's network policy (Docker Sandboxes) present and unchanged, read through the OS's or the runtime's own commands, and from inside, a direct connection to a public address and to my machine failing; no MCP server of my machine reachable; a warning if a VPN interface is up on my machine. Inside the VM, it also reads the agents' settings as they apply them (Claude Code's `/status` names the managed source in force; no connector, messages from other sessions refused); root could fake what it finds inside, so the checks from outside are the ones that count. The agents stay stopped if it fails, so an update of the runtime or of Windows cannot quietly undo F1's checks.

**The manifest** (decided on 2026-12-19): one file per sandbox on my machine listing every resource created outside the VM (the VM itself, token and service account ids, keychain entries, the proxy's certificate authority, Access tokens), each written before it is created. A crash half-way leaves nothing unknown: `destroy` can be run again and resumes from it.

### Isolation

- **Agent user with passwordless `sudo`**: full control inside, by design.
- **Nothing from my machine inside**: no shared folder or mount, no copy of my `gh` login, OVH or Cloudflare credentials, kubeconfig, SSH or GPG keys (agents commit unsigned), no Docker socket of the host. Repos are cloned inside, by the agent; files move only through `cp`.
- **What the VM can reach on my side**: nothing but the proxy's port. A NAT'd VM reaches my machine's listening ports and my local network (router, other devices) unless a rule outside the VM blocks it (root can undo a rule inside): that rule is the restricted network's ([Network](#network)): it also keeps the other sandboxes out of reach, IPv6 included, stays with `network.mode: open`, `create` refuses to start a sandbox without it, and each `start`'s self-test checks that it is still there. On Windows, LLMNR, NetBIOS and mDNS name resolution and WPAD's proxy auto-detection are turned off on my machine (M3): a VM can answer those lookups and capture my Windows login's hash. No VPN is up on my machine while a sandbox runs: the proxy refuses addresses by type, not by route, so hosts reachable only through a VPN would be reachable from the sandbox; `start` warns while a VPN interface is up.
- **My machine's side** (D13): the CLI, the proxy, their keychain entries and the Bitwarden data folder run under **a separate standard account of my machine**, holding none of my keys. From M7 on agents write this CLI: a bad change that slips through my review then reaches only the sandbox material, not my `gh` login, SSH or GPG keys. That account, created in F0 so the trials already run under it:
  - is used in **its own Windows session**, by switching user: its session stays open, disconnected, while I work in mine, so the proxy keeps running, and it is never signed out while a sandbox runs. Never with `runas` on my desktop, where its processes could read my keystrokes (the passwords I type included) and my clipboard, and type into my windows; nor through OpenSSH to `localhost`, which opens port 22 to my local network and gives a key-based session none of the credentials the keychain needs (decided on 2026-12-19);
  - can read none of my data beyond the shared folders below, in my profile or elsewhere (other drives, `C:\Users\Public`, `ProgramData`), checked over each drive and each folder that holds my data with an access-check tool (Sysinternals' `accesschk`, free) run from my account with its name, plus a try as it, since `accesschk` does not count rights given to the INTERACTIVE group; and can write no folder on my `PATH`, nor any program that starts on its own (services, Run keys, scheduled tasks) or its folder, where a file it drops would run as me or as administrator (a folder made at a drive's root, or an app's folder in `ProgramData`, is often writable by every account);
  - exchanges files with my account only through **shared folders**, outside both profiles and off any `PATH`, each one way (decided on 2026-12-19): **configs** (the sandbox configs, the agents' setup folders, the CLI's settings and the forbidden-values list; my clone of the private config repo), written by me, read-only for the CLI's account; **inbox** (what `cp` sends in), written by me, read and emptied by the CLI; **hand-over** (a GitHub token, one file at a time), written by me, read and deleted by the CLI, never read by `cp`; **quarantine** (what `cp` brings out, the collected transcripts), written by the CLI's account, read by me, never run;
  - gets the restricted network's firewall rule set once from my admin account, on a fixed port range, since a standard account cannot change it;
  - runs only binaries CI built from a tag of mine, downloaded, checked against their attestation and installed by one script run from my admin account (kept in my own scripts folder, outside every repo, so agents never edit it), into a folder the CLI's account cannot write, so the file checked is the file installed and a flaw in the proxy cannot replace it (from M7; until then, builds I make from my own branches); never `task` or `go run` from an agent's branch.
- **My admin account**: an administrator account of my machine, used through UAC for installs and the firewall rule (my own account, if it is the administrator); never the CLI's account.
- **The quarantine is hostile** (decided on 2026-12-19): what lands there was written by a sandbox or, through a bad release, by the CLI's account, which runs `cp`'s checks itself. So I never browse it in Explorer: a script of mine, in my hooks folder outside every repo, lists it and refuses what `cp` should have refused, and a plain viewer opens a file; the transcripts are decrypted with `age` and their control characters escaped by that script, never by this project's binary; my git config keeps `safe.directory` free of `*`, so a repo there owned by the CLI's account stays refused. On my machine (M2), outgoing NTLM is limited to an exception list (`RestrictSendingNTLMTraffic`, audited first), outgoing TCP 445 to the internet is blocked and the WebClient service is off, so a file that slips through cannot send my Windows login's hash out.
- **From M7 on, agent-written code never runs under my account** (decided on 2026-12-19): from M7 agents write this whole repo, not only the CLI, and its hooks, `.mise.toml`, `Taskfile` and editor settings run code too. In my clones of a repo they write: no hook from the repo (`core.hooksPath` set to a folder of mine, which holds the forbidden-values check), no mise (or only in its paranoid mode, which ties trust to the file's contents), no `task`, no editor that trusts the workspace, no agent. A bot's pull request is merged from my own `gh` with `gh pr merge <number> --match-head-commit <the commit I reviewed>`, so a push made after my review is not merged, and never with my bypass of the rulesets (`gh` runs no repo code); tags come from my clone, where no repo hook runs. I review agents' branches in the browser or in a sandbox, and an agent that helps me review runs in a sandbox too.
- **The bot signs in only in my own session**, never in the CLI's: its token is made there and handed to the CLI as a one-time file in the hand-over folder, which the CLI reads and deletes. A github.com session of the bot under the CLI's account would let a bad CLI change take the bot over, as D11 avoids for its password.
- **The CLI's account in doubt** (a flaw in the proxy, a bad release): the account recreated, the identity-making credentials and the Bitwarden master password rotated, every token of the bot revoked, its fork and the repos it reached reviewed. A `rebuild` does not cover it: the account lives outside the sandboxes.
- **Resources**: VM size from the config ([Size and host](#size-and-host)); `stop` when not in use. A cloud runtime later for machines too modest for a local VM.

### Size and host

Estimates of 2026-12-19 from what runs inside. Measured in F1 on a 2 GB sandbox: about 740 MB of the host's memory idle, 1.1 GB with Claude Code waiting in remote control, and 340 MB of disk ([ADR 0001](adr/0001-runtime.md)); Docker work was not measured on the host.

| Profile | vCPU | RAM | Disk |
|---|---|---|---|
| Agent only (chat, web, git, small repos) | 2 | 2–3 GB | 15–20 GB |
| With Docker work (k3d, kind, Molecule) | 2–4 | 6 GB | 30–40 GB |

- **RAM**: Ubuntu and Docker idle, about 0.5 GB; Claude Code, a few hundred MB per session, and remote control runs several; a k3d or kind cluster, 0.5 to 1 GB; builds spike higher.
- **Disk**: the system about 3 GB, the tools mise installs about 2 GB, Docker images and a build cache that keeps growing. The VM's disk grows as it is used, but the space must be free on the host.
- **The proxy**: one Go binary of about 15 MB; it decrypts all the sandbox's HTTPS, a few tens of MB of RAM and little CPU at an agent's pace, a little more while it unpacks a `git push`. It runs with both runtimes.
- **Several sandboxes**: each running one adds its full size; a stopped one keeps only its disk.

**Host requirements**, for the README (M8):
- a 64-bit CPU with virtualization on in the firmware (VT-x or AMD-V), or Apple Silicon for Docker Sandboxes on macOS;
- Windows 11 (Home included, F1) with the Windows Hypervisor Platform for Docker Sandboxes or Multipass 1.17's default driver; macOS 14+; Linux with KVM;
- RAM: 8 GB for one agent-only sandbox, 16 GB for one with Docker work, 24 to 32 GB for two of those side by side; WSL2 or Docker Desktop running at the same time takes its own share;
- an SSD with 20 to 40 GB free per sandbox, on the system drive or another one if the runtime can store its VMs there (Multipass can; Docker Sandboxes documents no setting for it on Windows, F1);
- admin rights once, to turn on the hypervisor, install, and set the restricted network's firewall rule; a separate standard account for the CLI, used in its own session ([Isolation](#isolation));
- not a VM itself: a cloud desktop or a work VM rarely allows a VM inside; there, the cloud runtime ([Later](#later));
- accounts: a paid Claude plan (remote control): for now an organization account I am allowed to use, a personal Pro or Max account later (D14); and, with Docker Sandboxes, a free Docker account made for this use; with identities, a GitHub bot account, the CLI's Bitwarden account with an authenticator app, and an `age` key pair for the transcripts.

### File transfer

`cp` copies files both ways, when I run it; never a shared folder.
- **In**: a file I put in the inbox folder ([Isolation](#isolation)): a document, a dataset. Never a secret: anything inside, the agent can read. `cp` never reads the hand-over folder, and refuses a file that looks like a credential (a GitHub or Cloudflare token's pattern, a private key).
- **Out**: what comes out was written by the agent, so it is untrusted. The CLI refuses links and paths outside the target folder (a crafted archive could otherwise write anywhere on my machine) and never copies a `.git` entry out, folder or file (its hooks and config would run agent code at my next `git` command), nor a folder holding a bare repository (`HEAD` with `objects` or `refs`), whose `config` git runs (`core.fsmonitor`) as soon as I open the folder; my own git config sets `safe.bareRepository=explicit` too. Names are normalized first, so that Windows' other spellings of `.git` are caught too (`.GIT`, `.git.`, a trailing space, the short name `GIT~1`, `.git::$INDEX_ALLOCATION`), and names with `:`, a trailing dot or space, or a reserved device name are refused, as are the files Windows acts on when their folder is merely opened (`.lnk`, `.pif`, `.symlink`, `.url`, `.website`, `.appref-ms`, `.msc`, `.library-ms`, `.searchConnector-ms`, `.search-ms`, `.scf`, `.theme`, `desktop.ini`), which can send my Windows login's hash to an outside server. Files land in the quarantine folder ([Isolation](#isolation)), outside any repo, marked on Windows as downloaded from the internet (Mark of the Web). Code comes out through pull requests, not `cp`; a copied file is opened, not run. Transcripts are read through my own script, which escapes their control characters ([Isolation](#isolation)), since a terminal escape sequence can write my clipboard.
- **How**: in, the runtime's own copy command (`multipass transfer`; for `sbx`, checked in F1). Out, never the runtime's copy, which writes to my disk before any check of the CLI's (`kubectl cp` had that flaw, CVE-2019-1002101): the CLI streams a `tar` archive through the runtime's command execution, reads it itself, and writes only the regular files that pass the checks into a fresh staging folder, then into the quarantine.

### Identities

**Three authentications not to mix**:

| Who | With what | What it opens |
|---|---|---|
| Me → the sandbox | The CLI on my machine (`shell`, `attach`); my claude.ai account (remote control) | The terminal; driving the agent from the app |
| The agent → GitHub, Cloudflare, OVH, Kubernetes | The sandbox identities, created at `create` and added by [the proxy](#the-proxy), outside the VM (D9) | `gh`, `git`, `terraform plan`, `kubectl get`, with minimal rights |
| Me at `create`, and at `start` for a renewal | The sandbox Bitwarden account (D11): the identity-making credentials (Cloudflare token creator, Cloudflare Access service-token creator, OVH credentials allowed to manage service accounts, the Kubernetes token minter) | Creating and renewing the sandbox identities |

"Dedicated credentials" means **never** my `gh auth login`, my OVH or Cloudflare credentials, or my kubeconfig copied into the VM: they open everything. The identity-making credentials are the crown jewels: fetched by the CLI from its Bitwarden account on my machine only when needed, never written to disk, never in a sandbox, and each as narrow as its service allows (I1 to I3). Some stay **close to admin** all the same: Cloudflare's token creator can create a token with any permission and no IP limit, and OVH credentials that can write IAM policies can grant themselves anything, so the threat model counts them as my accounts themselves.

**Bitwarden** (D11):
- **A free account of its own**, not my own password manager: an unlock opens everything the account holds, and from M7 the CLI that unlocks it is written by agents. With the CLI under its own account of my machine (D13), a bad change that slips through my review reaches only the sandbox material.
- **Only what the CLI uses** (decided on 2026-12-19): the identity-making credentials. The bot's password and recovery codes stay in my password manager: the CLI never needs them, and with both a bad CLI change would take over the bot, beyond the reach of any `destroy`.
- **`bw` with its own data folder** (`BITWARDENCLI_APPDATA_DIR`), so the CLI's `bw` only knows that account; my own password manager is never installed or signed in under the CLI's account.
- **Unlocked interactively** (master password) at `create`, `destroy`, and `start` when a renewal needs it; the session key lives only in the CLI's process, never in my shell, a file or a sandbox. Never `bw serve` (a local API any process on my machine could call). `bw` is never installed in a sandbox.
- **The account's master password** sits in my password manager, which the CLI never opens.
- **The bot's 2FA codes** from a free authenticator app: code generation inside the vault is a paid Bitwarden feature; the secret stays in the app, with no copy kept, and the recovery codes in my password manager are the backup.

- **GitHub** (F3). Recommended: **one bot account** (GitHub's terms allow one machine account per person), a collaborator on the repos it works on, never Admin, or, on a public repo, no role at all ([Fork mode](#fork-mode), this project's own repo included): rulesets, settings and collaborators stay out of reach, branch rules force pull requests, and the agents' commits show up as the bot. **In the MVP, fork mode only** (D15). Where it is a collaborator (Write), after the MVP, traps closed by rulesets and by the proxy:
  - it **can merge its own pull requests** unless a ruleset requires an approval, with me in the bypass list;
  - **its own approval counts** on anyone else's pull request, since any approval from someone with Write does: a `CODEOWNERS` file with `* @me` and code-owner review required in the ruleset, so only mine counts;
  - it **can push after my approval and then merge** unless the ruleset dismisses stale approvals and requires approval of the last push;
  - a token with the `workflow` scope can push a workflow that **reads the repo's secrets**: no `workflow` scope, secrets only in environments that need my approval;
  - it **can post commit statuses** that pass a required check, with `[skip ci]` so the real one never runs: each required check pinned to GitHub Actions as its source;
  - it **can edit releases and their files, and move or delete tags**: a tag ruleset on creation, update and deletion, and immutable releases;
  - it **can edit my comments and my pull requests' descriptions** (and my issues where its access allows), still shown as mine, so the next agent would obey text I did not write: the proxy lets it edit or delete only issues, pull requests and comments the bot wrote, and agents act only on what I wrote and nobody else edited;
  - it **can push to, force-push or delete any branch but `main`**, a branch that deploys or one of mine included: the proxy lets it create, update or delete only branches under `bot/<name>-<id>/`.

  One token per sandbox, revoked at `destroy`; likely a classic token created by hand, since no API creates personal tokens (about a minute per sandbox), in my own session, signed in as the bot, and handed over through the hand-over folder ([Isolation](#isolation)). It stays in the keychain of the CLI's account, and [the proxy](#the-proxy) adds it to requests for GitHub's hosts only: GitHub Free cannot limit a token to an IP, so a copy would work from anywhere. The agent still uses it, through the proxy, for everything its scope allows while the sandbox lives, and a classic `repo` scope reaches **every repo the bot can see**: hence the `github.repos` list, required (decided on 2026-12-19), which the proxy enforces on the API, on GraphQL and on `git`'s paths, and the proxy's allow-list of writes ([The proxy](#the-proxy)). Alternative, for the repos where the bot is a collaborator: a GitHub App without Administration; its key stays on my machine, and the proxy renews the hourly tokens (compared once collaborator mode comes back, built only if it clearly wins, D10, D15). **`gh` comes with this identity**: installed at `create`, it and `git` going through the proxy; a sandbox without a GitHub identity has no `gh`.
- **Claude Code**: my subscription login, **the most valuable secret of the sandbox** (not limited to a project). Held by the proxy, with remote control's own secrets, and logged out at `destroy` (F2, [ADR 0002](adr/0002-agents.md)). From inside it would still work for everything it opens, cloud sessions included, so the proxy adds it only to the calls on the agent adapter's list ([Agents](#agents-terminal-and-remote-control)). Codex, once added, the same way.
- **Infrastructure identities, read-only** (D6, decided on 2026-12-18). Agents read and run `terraform plan`; `apply`, Ansible and every change stay on my machine or go through pull requests ([Work process](#work-process)). All three are created and revoked through APIs, so no manual step per sandbox (unless I2 finds that OVH's IAM cannot confine the credentials that make them), and all three are added by the proxy. **Each brings what it needs to be usable** (decided on 2026-12-19), installed at `create` only when it is in the config, so the agent can use it from a chat with no repo cloned; Terraform stays a repo tool, and inside a repo its `.mise.toml` versions come first on `PATH`:
  - **Cloudflare** (I1): an API token per sandbox, created through the API by a token creator that is itself limited to my public IP and expires; read permissions only on the chosen zone (DNS, Access), plus Tunnel read, which Cloudflare grants only for the whole account; **limited to my public IP**, expiring after the sandbox's `lifetime`, deleted at `destroy`. The proxy adds it on Cloudflare's API; `CLOUDFLARE_API_TOKEN` in the VM, which Terraform's provider and Cloudflare's tools read, holds a placeholder. No CLI needed (the API answers `curl`).
  - **OVH** (I2): a **service account** (OAuth2 client credentials) per sandbox, created through the API, with an **IAM policy** listing one by one the read actions allowed on the VPS and the domains: not the snapshot download (the whole VPS disk) nor the domain's transfer code, and no reinstall, reboot, rescue mode, console, orders or billing. Deleted at `destroy`; past the sandbox's `lifetime`, the proxy stops renewing its tokens until the next `start`. The proxy holds the client credentials, renews the tokens and adds them on OVH's API; the variables OVH's Terraform provider reads hold placeholders, if the provider accepts that (I2). OVH's official CLI installed too if it supports service accounts (I2).
  - **Kubernetes** (I3, once a cluster of mine exists): a service account per sandbox with the `view` role (resources and pod logs, **never Secrets**, though ConfigMaps, pod environment variables and logs can still hold one), a token expiring after the sandbox's `lifetime` (within the cluster's maximum), renewed at each `start`; deleting the service account invalidates it. Created by a minter that can only create service accounts and their tokens in one namespace, and cluster-wide bindings to the `view` role alone, rather than with my admin kubeconfig; since RBAC limits the role a binding grants but not who gets it, an admission policy (a ValidatingAdmissionPolicy, built into Kubernetes) lets its bindings name only service accounts of its namespace. `view` also gathers the read rules of custom resources, which I3 lists. Where the API sits behind Cloudflare Access, the sandbox also gets its own Access service token, read-only path, deleted at `destroy`. The proxy adds them; `kubectl` is installed with a kubeconfig holding placeholders. Changes go through pull requests.
  - **Not given**: SSH to my servers (Ansible needs root, even in check mode), write rights anywhere, and a Terraform state that holds secrets (checked in I1 and I2).
  - **Terraform state**: `plan` reads it from its backend with a credential that is read-only too, an identity of its own held by the proxy (I1; an S3 backend signs each request rather than taking a header), and `plan -lock=false`; never one that could change the state before an apply (I1, I2).
- **Later**: GCP (a dedicated service account with minimal roles), Hetzner Cloud, Vault.

### Fork mode

Decided on 2026-12-19: on a **public** repo, the bot can work **from its own fork, with no role on the repo**, instead of as a collaborator. A repo picks it when it wants the limits enforced by permissions rather than by rulesets: the bot cannot push a branch or a tag there, approve in a way that counts, merge, start a workflow (its comments aside: the upstream's side, below), post a commit status, edit a release, or touch the settings, whatever the rulesets say. **This project's own repo works that way** (decided on 2026-12-19), and **in the MVP every repo does** (D15).
- **A bot account only**: a GitHub App cannot own a fork.
- **Public repos only**: forking a private repo needs read access to it, so a role (the option of an organization with a Read bot is that case, [Later](#later)).
- **The fork is made once, by hand**, signed in as the bot: forking creates a repo, which [the proxy](#the-proxy) refuses. It is public like its upstream, so what the bot pushes there is public at once, as a branch of a public repo would be.
- **The bot is admin of its fork**: none of the fork's settings (deploy keys, webhooks, collaborators, Pages, Actions, wiki) is on the proxy's allow-list ([The proxy](#the-proxy)), so nothing added there outlives the sandbox's token; Actions stay off on the fork (GitHub leaves them off on a new fork); `destroy` checks it.
- **The upstreams are listed in the config** (`github.upstreams`): the proxy lets the bot open pull requests on them and comment on its own pull requests there; issues, and comments anywhere else, stay refused. Each upstream and the bot's fork of it count as listed in `github.repos`.
- **Workflows on its pull requests wait for my approval**: the upstream requires approval for workflows from all external contributors (a repo setting).
- **Syncing the fork**: the bot's token has no `workflow` scope, and GitHub then refuses a push that adds or changes a workflow file unless the same file already sits on another branch of the same repo, here the fork. So once the upstream's `main` changes a workflow, the bot can push nothing based on it until its fork's `main` holds that file. F3 checks whether GitHub's fork sync (`merge-upstream`) works with the bot's token through the proxy; otherwise I sync the fork by hand, signed in as the bot in my own session.
- **The upstream's side belongs to the upstream** ([Work process](#work-process)): its merge path must accept a pull request from a fork; a step that pushes to the pull request's branch (a signed squash, for example) pushes to the fork, which needs "Allow edits by maintainers" on the pull request (`gh pr create` turns it on by default). So do its workflows on comments and reviews: the bot's comment on its pull request starts the upstream's `issue_comment` workflows (`pull_request_review` and `workflow_run` too) from its default branch, without the approval fork pull requests wait for; such a workflow checks the commenter's permission and puts no event text into a `run:` step (zizmor flags it).

### Write identities

Decided on 2026-12-19: **only GitHub writes for now**; write access on another identity is for [later](#later), under the same rules.
- **Added by the proxy**, as every identity (D9); with an expiry where the service allows one; revoked at `destroy`.
- **Opt-in and scoped**: `access: write` in the config for any identity other than GitHub, limited to the smallest unit the service allows.
- **A way out of the sandbox**: a write identity lets data out wherever what it writes can be read from outside, or runs code with open internet: a public repo or CI on GitHub, a DNS record anyone can read or a Worker on Cloudflare, a pod on Kubernetes, the VPS on OVH. So the proxy lets through only the writes on the identity's list ([The proxy](#the-proxy)). GitHub stays a way out all the same: what the bot pushes to a public repo or to its fork is public at once, and a pull request from a branch of the same repo runs scripts the agent changed (the `Taskfile`, a test) on GitHub's runners, with open internet and without my approval; in fork mode those runs wait for it. The threat model says so.
- **Logged**: the service's log of that identity's actions is collected at `destroy`.
- **Without my review**, within its scope: a mistake or a prompt injection applies directly, and the threat model says so. GitHub keeps a review: its writes land in branches and pull requests, and `main` needs my approval.

### The proxy

Built in the CLI, for both runtimes (decided on 2026-12-19): Docker Sandboxes' own proxy works by host, method and path, so it can neither parse GitHub's GraphQL nor check writes against the forbidden values; with Docker Sandboxes, the sandbox's network is blocked but for its own port of this proxy, by the runtime's rules, enforced outside the VM, and this proxy holds the Claude login as well.

Changed on 2026-12-22, from F1's trial (`sbx` 0.57.0): the plan was to chain Docker Sandboxes' proxy to this one through its upstream proxy setting, so that it kept the Claude login. That setting failed three of F1's criteria: an HTTPS request to an IPv6 address, with no server name, left directly; two sandboxes sent to two ports both came in by the same one after a restart of `sbx`'s daemon; and with the setting removed, traffic left directly instead of being refused.

- **What it holds**: every identity of the sandbox (D9) and the sandbox's certificate authority, in the keychain of the CLI's account, deleted at `destroy`. The authority's key is ECDSA: Windows' credential store refuses a value over 2,560 bytes, too small for an RSA-4096 key. That store has nothing in a network logon (SSH, WinRM), so the proxy starts from the CLI's account's own session ([Isolation](#isolation)), checked in M3.
- **Runs on my machine**, under the CLI's account (D13), started and stopped with the sandbox; the VM reaches this one port of my machine and nothing else on my side ([Isolation](#isolation)); it listens only on the interface the VM uses.
- **The VM's HTTPS goes through it, decrypted**: the VM trusts the sandbox's certificate authority, so the proxy sees each request's host and method and applies the [restricted network](#network)'s rules. On a host where it holds a credential, **every login the VM sends is stripped**, whatever its form (`Authorization`, a service's other login headers such as Cloudflare's global key or OVH's signed headers, an API key header, cookies, a user and password in the URL, a token in the query string), and the sandbox's own is added; only the headers the adapter lists pass. So the agent only ever reaches the sandbox's account, never one an attacker hands it. The hosts of `network.write` have no identity, so the proxy cannot know every way they accept a login (GitLab takes a `PRIVATE-TOKEN` header or a `private_token` in the query string): there it lets through only `git`'s fetch (a POST to `…/git-upload-pack` with `git`'s content type) with the headers of its allow-list, so no push or upload with an attacker's login gets out; an entry marked `any: true` (a remote MCP server with no login) takes POST, with the headers of MCP's HTTP transport added to the list (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` and any `Mcp-Param-*`, required since its 2026-07-28 revision; for servers on revisions 2025-03-26 to 2025-11-25, also `Mcp-Session-Id` and `Last-Event-ID`, and DELETE to close a session), and stays a way out (threat model).
- **Never toward my side** (decided on 2026-12-19): the proxy runs on my machine, so "reads anywhere" would otherwise reach my machine's services, my router and the other sandboxes on the VM's behalf. It resolves each name itself and refuses a request whose host, named or resolved, is a loopback, unspecified (`0.0.0.0/8`, `::`), private (RFC 1918, `100.64.0.0/10`), link-local, unique-local or multicast address, one of my machine's own, or in the virtual switch's subnet. Also refused: my public IPv4, looked up at `start` and again whenever it changes, since a home router usually answers on it from inside the network (its admin page, any port forwards), and the global IPv6 prefixes of my machine's interfaces, where the router and other devices may have public addresses; an IPv4 address held inside an IPv6 one (mapped `::ffff:`, the old IPv4-compatible `::a.b.c.d`, NAT64's `64:ff9b::/96`, 6to4's `2002::/16`) is checked as that IPv4. Then it connects to the very address it checked, so a name cannot switch to another in between. The VM's own addresses never reach the proxy (`NO_PROXY`), so a local k3d cluster still works.
- **GitHub's writes on an allow-list** (decided on 2026-12-19, replacing a list of refused endpoints): each write identity's adapter lists the writes its work needs, and the proxy lets through only those, on the repos the sandbox may reach. This is the one list of them; the other sections link here. For GitHub, measured in M4 and M5 from what `gh` and `git` need; the MVP uses fork mode only (D15), so the items marked *after the MVP* wait for collaborator mode:
  - pushing branches to its fork, and after the MVP to the repos the bot is a collaborator of, only under `bot/<name>-<id>/`: the proxy reads the branch names in what `git` sends and refuses creating, updating or deleting any other;
  - syncing its fork (`merge-upstream`), if F3 found that this route works;
  - opening pull requests from its fork on the config's upstreams ([Fork mode](#fork-mode)), and after the MVP on the repos it is a collaborator of;
  - on the upstreams, comments only on its own pull requests (their author looked up through the REST API), and editing or deleting its own comments, which GitHub limits to the bot's own since it has no role there;
  - *after the MVP*: issues and comments on the repos it is a collaborator of, and editing or deleting an issue, a pull request or a comment there only if the bot wrote it, by the proxy's own lookup of its author, on the REST API and on GraphQL alike.

  Everything else is refused, among them: creating a repo (from a template too), a fork or a gist; a transfer; invitations; approving a pull request, merging it or turning on auto-merge; writing a release or uploading its files; commit statuses; `/dispatches`; approving or re-running a workflow run; any setting of its fork.
- **Only the sandbox's repos** (`github.repos`, required since 2026-12-19, with the upstreams and the bot's forks of them): the GitHub adapter ties each request to a repo, by its path on the API (`/repos/<owner>/<repo>/…`) and for `git` (`/<owner>/<repo>.git/…`), and by its fields in GraphQL (below). A request tied to a listed repo gets the token, and so does one that tells nothing about other repos (`/user`, `/rate_limit`). A read of the releases and tags of an unlisted repo gets it too once the proxy has looked that repo up as public (mise's lookups, [Tools](#tools)). Any other request the proxy cannot tie to a listed repo (`/search`, paths by repo id such as `/repositories/<id>`) leaves without the token on the REST API, so only public repos answer and a write there is refused. On GraphQL, which answers nothing without a login, a query passes with the token in the MVP, since the bot can read only public repos (D15); after the MVP, such a request is refused with a clear message.
- **GraphQL parsed**: the proxy parses each document (`vektah/gqlparser/v2`, without a schema, with its token limit). **In the MVP** (D15), a document holding a mutation passes only if that mutation is `createPullRequest`, alone in its document, on one of the upstreams (its `repositoryId` among their ids, fetched at `create`); any other mutation is refused with a message naming the REST call to use instead (`gh api`); queries pass, but for one that holds the word `mutation` or `subscription`: GitHub's reader and the proxy's can disagree on where a string or a comment ends, so a mutation could hide there. **After the MVP**, with collaborator mode: GitHub's mutations name their target by an id, not by a repo, so a mutation passes only if it is on the list, alone in its document, and tied to a listed repo by the proxy's own lookup of the ids it names; one that edits or deletes an issue, a pull request or a comment, only on one the bot wrote. A query passes only if each of its root fields is tied to a listed repo (`repository(owner:, name:)`, or `node` and `nodes` with ids the proxy looks up) or tells nothing about other repos (`viewer` without its repo lists, `rateLimit`); any other (`search`, a user's or an organization's repos) is refused.
- **It reads untrusted traffic**: the destination is fixed when the connection opens, and the TLS server name and each request's host (HTTP/2's `:authority` included) must match it; the real server's certificate is checked; each request is parsed and sent again, never passed through as raw bytes, with the headers' total size capped. Where a request can carry a login or a write, only the headers of an allow-list pass, the others dropped rather than refused: on an identity's host, the identity adapter's own; on an agent's provider hosts, the agent adapter's; on a `network.write` host, `git`'s, and MCP's too on an `any: true` one. On reads elsewhere, every header passes within the total cap and is checked against the forbidden values (D15); a list measured from the tools of M3's done criteria (`apt`, `npm`, `pip`, Go, `docker`, mise, `git`) is for [later](#later), if the cap proves too loose. Off the write list, a protocol upgrade (WebSocket, HTTP/2's extended CONNECT), a body, `Transfer-Encoding` and `Expect` are refused, so a read cannot become a two-way channel. Plain HTTP (apt's mirrors) goes through the same rules. Each service's login scheme (a header, OAuth2 tokens the proxy renews, or a signature on each request) is tested in M4 and I1 to I3.
- **It logs metadata only**: time, host, method, status, sizes, the URL's length and how long the proxy held the request; never headers or bodies, nor, on other hosts, the URL's path and query, which can carry secrets. On the identities' hosts, where the login sits in a header, it also logs the path and the GraphQL root fields (the operation's name is the client's choice, so it proves nothing), so the identities' actions can be read back. The self-test's request goes to a reserved name (under `.invalid`) that the proxy answers itself, never sending it out; the proxy records that this sandbox's test value came through, not the value. That log is out of the VM's reach, and `destroy` collects it.
- **Forbidden values** (decided on 2026-12-19): every write (any request with a body, on any host but the agents' providers, below) and every request's URL, and a read's headers (D15), are checked against the list of my infrastructure's identifiers, the one my own git hook uses ([Sandbox config](#sandbox-config)), which the CLI's account reads and no sandbox ever does. From M7 the bot writes the commits and that hook no longer sees them: this check takes over, before anything is public.
  - **What it reads**: compressed bodies, JSON and its base64 fields (files sent through GitHub's API), a `git push`'s pack (files, commit messages, branch names; M5 settles how it reads the parts git sends as changes against what GitHub already holds; git's protocol gives a lever: a client must not send such a thin pack when the server advertises `no-thin`, which the proxy can add to GitHub's answer), the URL once decoded, and base64 in text; values match in any case. Hex and reversed text are for [later](#later). An upload it cannot read (a binary file, an archive, an image layer) is refused unless the sandbox's config allows it (`network.unreadable`).
  - **Exempt per value, never per host**: a value is not checked on its way to the services its entry names (a Cloudflare zone id sent to Cloudflare's API, a host name in a request to that host); GitHub is never exempt. The agents' providers are not checked: their requests carry the conversation, and so what the agent read; their telemetry and feature-flag hosts are ([Adapters](#adapters)).
  - **A hit stops the sandbox**: the first refusal cuts all of that sandbox's traffic until I lift the stop with `resume` ([Lifecycle](#lifecycle)), so refusals cannot be used to test guesses one by one and rebuild the list. The VM learns only that a forbidden value was found; the log on my side gets which entry and where, never the value.
  - It catches mistakes and simple hiding, not a value encoded on purpose (threat model).
- **Only its own sandbox**: a listening port per sandbox, accepting connections only from that VM's address, and a per-sandbox proxy password (on a shared virtual switch, a password alone could be captured by another VM), so a sandbox cannot use another's credentials. With Docker Sandboxes, a rule per sandbox opens only its own port, so the port tells them apart and several run side by side (D7); its connections come from my machine's loopback, not from the VM's address, so the password is what keeps my machine's other programs from using a sandbox's credentials.
- **With `network.mode: open`**, it is still the only way out (changed on 2026-12-23, F1). The identities' hosts and the agents' providers keep their rules. Everywhere else, any method passes, and any TCP port through CONNECT, without being decrypted or checked against the forbidden values; my side stays refused, by the address each name resolves to. A connection to a service by its address rather than its name gets no credential.
- **Built on Go's standard library** (2026-12-21, [What already exists](#what-already-exists)): since Go 1.27, HTTP/2 is part of `net/http`, so the interception, rebuilding requests and the dialer need no proxy framework (goproxy and go-mitmproxy read for their edge cases, not imported). Candidate modules, each through the `go.mod` label: `golang.org/x/oauth2`, AWS's SigV4 signer, `vektah/gqlparser/v2`, `klauspost/compress` (zstd) and `andybalholm/brotli` 1.2.7 or later, `zalando/go-keyring`. Written here: OVH's signature (about 20 lines); the address check on `net/netip`, since `IsPrivate` misses IPv4 inside IPv6 and the Go team declined to widen it; the `git push` reader, with go-git only as a test oracle (one of its 2026 advisories is a pack read differently from git); the literal matching. Other gates' published GraphQL bypasses become tests in M4 and M5: a fragment, a comma or a byte-order mark before `mutation`, every POST to `/graphql` taken for a query, a rule keyed on the operation's name.

### Agents, terminal and remote control

- Once the self-test passes, the CLI starts a `tmux` session that holds the agents (never at boot, [Lifecycle](#lifecycle)). Claude Code runs as `claude remote-control` (server mode, several sessions in `same-dir` mode, since its worktree mode needs a git repository and `~/work` holds several) from `~/work`, where the agent clones repos, so the sandbox appears in claude.ai and the app without opening a terminal. Server mode exits after about 10 minutes without network (the proxy stopped, my machine asleep): a script of the sandbox starts it again, waiting between tries and never giving up (a Docker Sandboxes VM has no systemd, F1; a start right after a stop is refused once, F2).
- **claude.ai connectors** (decided on 2026-12-19): Claude Code logged in with my claude.ai account gets that account's connectors automatically, and they reach the internet from Anthropic's side, whatever the sandbox's network. So the account the sandboxes use (D14) has its connectors removed where I can, the proxy refuses the connectors' paths (F2), and the image turns connectors off (`disableClaudeAiConnectors` in Claude Code's managed settings), a guard that root can undo (F2).
- **Claude Code's cloud sessions** (decided on 2026-12-19): the login the proxy adds also lets the agent start a cloud session on my account (`claude --cloud`), send a message into an existing one (`claude -p … --cloud <id>`) and pull one into the sandbox (`claude --teleport`). A cloud session clones and pushes through the account's GitHub connection, which would bypass the bot, `github.repos` and fork mode. Nothing turns them off: Claude Code's docs (read on 2026-12-19) describe no switch on a Pro or Max account (Team and Enterprise have an organization policy) and no setting for them alone (root would undo one anyway), a `claude setup-token` token cannot run remote control, and remote control and cloud sessions both use `api.anthropic.com`. So:
  - the account the sandboxes use has **no GitHub connection** where I can remove it: GitHub disconnected in claude.ai's connectors, the Claude GitHub App uninstalled from my GitHub account, and the `gh` token that `/web-setup` sent rotated if it was ever run; a cloud session started from a sandbox then neither clones my private repos nor pushes as me, it only has what the sandbox uploads. On the organization account (D14), an organization's GitHub App is not mine to remove, and its admin may turn cloud sessions off by policy; otherwise the proxy's refusal below carries it;
  - the account's cloud environments set to no network ("None"), a weak guard since the agent holding my login can likely change them;
  - the proxy adds the login only on the hosts and paths that Claude Code's own work and remote control use, measured in F2, and refuses Anthropic's other paths: connectors, cloud sessions, the list of my other sessions, the account's skills and plugins. A must of F2 while the sandboxes use the organization account (D14); these paths are undocumented, so they may change with any Claude Code update;
  - what stays open is in the threat model: a cloud session as a way out, on my subscription's limits, and my account's other sessions readable from a sandbox (`claude --teleport`).
- **My account's other sessions** (decided on 2026-12-19): a Claude Code session connected to remote control, as every sandbox's is, can list the account's sessions on other machines and in the cloud and send them messages (cross-session messaging, read in Claude Code's docs on 2026-12-19); by default, a session that asks for permissions accepts each message. Terminal sessions also download the skills and plugins enabled on the claude.ai account. Unchecked, an agent taken over in one sandbox could instruct another sandbox, or a session of mine running as me on my machine. So:
  - every sandbox's managed settings refuse messages from other sessions (`crossSessionInbound: refuse`), ask before a message leaves for another machine (`isolatePeerMachines`), deny the `SendMessage` and `ListAgents` tools (which also ends messages to subagents inside the sandbox), and download no skill or plugin from the account (`syncClaudeAiSkills` and `syncClaudeAiPlugins` off). Root can undo them in its own sandbox, not in the others, which refuse on their side; while the sandboxes use an organization account, its own policy replaces this file (below), so `crossSessionInbound: refuse` is also written to the sandbox's local settings (`~/work/.claude/settings.local.json`), where `refuse` applies over every other source, and the deny rules and `isolatePeerMachines` to its user settings;
  - my own Claude Code sessions refuse messages from other sessions too (set on 2026-12-19); where they share the sandboxes' account (D14), the account's skills and plugins, which they download, are among what the proxy keeps a sandbox from changing;
  - F2 checks that a message from one sandbox reaches neither another sandbox nor a session of mine.
- **The organization's policy, while the sandboxes use its account** (D14): a Claude Code policy its admin sets on claude.ai reaches every session signed in with that account and ranks first, so Claude Code ignores the sandbox's managed settings file, except the switches for connectors and for syncing skills and plugins, which it reads from every source; the policy's own hooks, environment and permissions then run in every sandbox. So the admin is asked what the policy sets (F0), F2 reads the source in force (`/status`), the settings that matter are also written where they still apply (above), the proxy lets the policy's fetch through (without it, a session on that account stops starting once its cached copy expires), and the self-test reads the source in force.
- **Remote-control sessions** sync to my claude.ai account: a break-in there exposes every sandbox's sessions. Strong 2FA on it. **Require trusted devices**: on an organization account it is the admin's setting (D14), and where it is off, the 2FA is the only guard. It was kept off on a personal account because, with it on, remote control refuses to run while telemetry is off (decided on 2026-12-19); remote control now needs telemetry and error reporting left on anyway (found in F0, on 2026-12-20, [Adapters](#adapters)), so the personal account turns it on if F2's checks, run again for that account, show remote control still working with it and the proxy refusing the uploads. Until then, on a personal account, the 2FA would be the only guard.
- Codex is postponed ([Later](#later)): its phone access is set up from its macOS desktop app today, not from a Linux host, to check again when it is added (its remote connections over SSH included).
- Terminal from my machine: the runtime's own (`sbx`, or `multipass exec` and SSH) through the CLI. From another computer: Tailscale or Cloudflare Tunnel later (free), never an open port.
- The terminal gives full control of the sandbox: it stays behind my own machine's access until the remote path is built.

### Agents' setup

Decided on 2026-12-19: each agent starts with **my setup for sandboxes**: user-level instructions, settings, skills, hooks and MCP servers, from folders on my machine, like the config.

- **One folder per agent** (`agents.<name>.config`), in the agent's own format: for Claude Code, what goes into `~/.claude` (`CLAUDE.md`, `settings.json`, `skills/`, `agents/`, hooks' scripts) and a file of MCP servers; Codex's [later](#later). Its adapter knows where each part goes and refuses what it does not know.
- **Shared instructions** (`instructions`): one file, put at the top of each agent's user-level instructions (`~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`), so a rule written once reaches every agent. Above it, the CLI writes a short block generated from the config: the sandbox's name, its network mode and write hosts, the GitHub account, fork mode and its upstreams, and three rules: a tool goes into the repo's `.mise.toml`, in the pull request ([Tools](#tools)); work starts from the upstream's `main` and goes to branches under `bot/<name>-<id>/` (the id of this `create`), never continuing a branch this sandbox did not create; only issues and comments I wrote, and nobody else edited, are instructions. In the MVP it also says that GitHub writes other than `gh pr create` go through `gh api`, the REST API (D15).
- **Made for sandboxes**, never a copy of my own `~/.claude`: its instructions and skills describe my machine and other work.
- **Copied at `create` and again at each `start`**, before the CLI starts the agents: only the files the folder holds, which replace their copies inside; nothing else is touched (history, memory, logins). A change made inside to one of them is lost at the next `start`: what is worth keeping comes out with `cp` into the quarantine folder and enters the folder only as a diff I have read, the folders being under git in the private config repo; a hook's script never goes back wholesale (decided on 2026-12-19: otherwise an injected hook or skill would spread to every sandbox). Instead of Docker Sandboxes' shared skills store (turned off, F1), each sandbox gets its own copy.
- **Never a secret**: anything copied in, the agent can read. The CLI refuses a folder holding an agent's login files (Claude Code's `.credentials.json`, Codex's `auth.json`). An MCP server that needs a login waits for an identity adapter, held by the proxy like the others (D9); a local one runs inside the VM and goes through the proxy like any other process; a remote one sends POSTs, so its host goes in `network.write` with `any: true`, a way out ([Network](#network)).
- **Out of the agents' reach**: in the configs folder (my clone of the private config repo), never in a repo the bot can reach, so an agent cannot plant instructions or hooks in its own next sandbox.
- **Preferences, not controls**: root can change any of it inside. The security settings stay in the managed settings, which the adapter writes and which override mine ([Agents](#agents-terminal-and-remote-control)).
- **Permission mode**: prompts off by default (`bypassPermissions`, decided on 2026-12-26, [ADR 0002](adr/0002-agents.md)), unless the folder sets another (Claude Code's `permissions.defaultMode`). The sandbox's limits do not depend on it: they come from its identities and its network, and prompts only slow a mistake down.

### Network

Decided on 2026-12-19 (D8): **restricted by default**; the agent reads the web freely and writes only through the sandbox's own identities.
- **The only way out is [the proxy](#the-proxy)**, enforced outside the VM: Docker Sandboxes' network rules, which refuse every destination but the sandbox's own port of it, or for Multipass a rule on my machine that blocks the VM's direct traffic, if F1 finds one, set once from an admin account; otherwise the restricted network needs Docker Sandboxes. No SSH, no raw TCP or UDP out, over IPv4 or IPv6; the other sandboxes out of reach too.
- **Reads anywhere** outside my side: GET and HEAD to any host (documentation, search, package registries, downloads) but my machine, my local network, my public addresses and the other sandboxes, with a cap on the URL's length and on the headers' total size, no body and no protocol upgrade, the URL and the headers checked against the forbidden values (D15, [The proxy](#the-proxy)).
- **Writes only to the write identities' hosts**: any other method (POST, PUT, uploads, `git push`) only to hosts where the sandbox has a write identity (GitHub), the agents' providers, and hosts added per sandbox in `network.write`, where only `git`'s fetch passes (another forge's `git clone`, which sends a POST) unless the entry is marked `any: true` (POST, and DELETE for older MCP servers, for a remote MCP server). A sandbox with no GitHub identity lists `github.com` there to clone from it. On the hosts of read-only identities, only the read endpoints that use POST, which their adapter names (a GraphQL API).
- **Only the sandbox's own accounts** there: the proxy strips every login sent from inside, whatever its form, and adds the sandbox's own, so the agent cannot push to an attacker's repo or upload to an attacker's account with a token the attacker hands it. On the hosts of `network.write`, whose logins the proxy cannot all know, only `git`'s fetch passes; an `any: true` entry is the exception, in the threat model. The agents' providers too: their login kept outside the VM and replaced at the proxy (F2); where it cannot be, the provider stays a way out, said in the threat model.
- **DNS** answered inside the VM for any name with a made-up address (a resolver set by the image; root can change it but gains nothing, since only the proxy's port is reachable), never looked up for real: the proxy resolves a host only when it connects to it, so a DNS name alone carries nothing out, and the VM's rule leaves a single port open, the proxy's (changed on 2026-12-19: a DNS server on my machine would have been a second one).
- **Everything inside goes through it**: Docker's daemon and the containers it starts (k3d and kind nodes, Molecule), Node (Claude Code), Python and Go tools, and apt (`HTTP_PROXY` too, for its plain-HTTP mirrors) get the proxy's address and trust its certificate authority (M1, checked in M3); tools that pin certificates are listed (M1).
- **Logged** by the proxy, outside the VM, metadata only.
- **What stays open**: data leaked on purpose, encoded so the forbidden-values check misses it, slowly through what a read carries (a GET to `attacker.example/<data>`, its headers within their cap, a DNS name), a few KB at a time, the log showing the host and the URL's length but not the data; web pages as the main source of prompt injection; what the agents run on their providers' servers, cloud sessions included ([Agents](#agents-terminal-and-remote-control)); reads leave from my public IP, so an admin page or a server that trusts that IP alone trusts the sandboxes too: my IP is never the only lock on one of mine (the Cloudflare tokens' IP limit only stops a copy used elsewhere).
- **`network.mode: open`** in a sandbox's config lifts it for that sandbox: the proxy, still the only way out, then lets the whole internet through over TCP and logs the hosts ([The proxy](#the-proxy)). My machine, my local network and the other sandboxes stay out of reach. Changed on 2026-12-23: it was a direct way out, but no set of `sbx` rules gave at once the whole internet, the proxy's port and nothing of my side ([ADR 0001](adr/0001-runtime.md)). The cost: no UDP (so no HTTP/3) and no ping, and a tool that ignores the proxy settings needs one of its own (a `ProxyCommand` for SSH).

## Threat model outline

`THREAT_MODEL.md` is written before the code (F4), after the trials (F1 to F3).

**Assets**: my machine's files and keys (password manager, GPG, kubeconfig, SSH), my personal accounts (GitHub owner, OVH, Cloudflare), the identity-making credentials (Cloudflare token and Access service-token creators, OVH credentials, Kubernetes token minter; some close to admin), the bot account (its password, its recovery codes and the authenticator app), my Claude login and claude.ai account (every sandbox's sessions and my own, cloud sessions included, its connectors and its GitHub connection), my own Claude Code sessions on my machine (they run as me), the sandbox identities' tokens and keys, the forbidden-values list (readable by the CLI's account), the transcripts (everything the agents saw), the Docker account (with Docker Sandboxes), the repos' `main`, this project's releases, the production infrastructure (VPS, DNS, cluster).

**Covered**:
- access to my files and keys: separate VM, no mount, nothing copied from my machine;
- my machine, my local network and the other sandboxes reached from the VM: blocked outside the VM but for the proxy's port, IPv6 included, with `network.mode: open` too; LLMNR, NetBIOS, mDNS and WPAD auto-detection off; and reached through the proxy itself: their addresses refused, named or resolved, my public IPv4 and my IPv6 prefixes included ([The proxy](#the-proxy));
- something of my machine shared by the runtime (Docker Sandboxes' SSH agent forwarding and skills store): turned off, checked in F1 and again from outside the VM by the self-test at each `create` and `start`, the runtime's version pinned;
- use of my accounts, or of the organization's data: the sandbox only holds its own identities; the claude.ai account it uses (an organization account for now, D14) gets its login only for Claude Code's own work and remote control, at the proxy, so, as long as that refusal holds, its connectors, cloud sessions and my other sessions stay out of reach, and no repo or data of that organization enters a sandbox; a personal account, the fallback, has no connector and no GitHub connection, and gets the same confinement only if F2 finds it workable, its cloud sessions otherwise as "Not covered" says;
- an agent taken over in one sandbox instructing another sandbox, or a session of mine that runs as me, through my claude.ai account (cross-session messaging): every sandbox and my own sessions refuse messages from other sessions, and sandboxes deny the tools and download nothing from the account ([Agents](#agents-terminal-and-remote-control));
- push to `main`, ruleset or settings changes: no role on the repos it works on in the MVP (fork mode, D15); after it, branch rules and a bot collaborator, never Admin;
- another branch pushed to, moved or deleted by the bot (one that deploys, one of mine): its pushes only under `bot/<name>-<id>/`, checked at the proxy;
- my comments or pull request descriptions edited by the bot, so that an agent obeys text I did not write: refused by GitHub in the MVP, the bot having no role (D15); after it, edits and deletions only on what the bot wrote, checked at the proxy on REST and GraphQL; agents act only on what I wrote and nobody else edited;
- the bot approving or merging a pull request, its own or another's, or pushing after my approval and then merging: no role on the repos it works on in the MVP (fork mode, D15); after it, on a repo where it is a collaborator, code-owner review required, mine, so its approval does not count; stale approvals dismissed; the last push approved; approvals and merges refused at the proxy; and my own merge pinned to the commit I reviewed (`--match-head-commit`), never through my bypass;
- a tag or a release made or changed by the bot, or a binary swapped: no role on the repos it works on in the MVP (D15); after it, where it is a collaborator, a tag ruleset on creation, update and deletion, immutable releases, release writes refused at the proxy; the release job behind my approval, its binaries attested, then downloaded, checked and installed by one script of my admin account;
- a dependency or a build tool changed by an agent's pull request so that the attested binary does harm: the release job pins Go and its tools in its workflow file, which the bot cannot change, and runs `go build` itself, never mise or `task`; a pull request touching them, `.mise.toml`, `Taskfile.yml` or the checks fails CI until I add a label the bot cannot (the list is in `.github/workflows/guarded-files.yml`), and the release job builds with `GOFLAGS=-mod=readonly`, `GOWORK=off` and `GOTOOLCHAIN=local`; `govulncheck` in CI, few dependencies;
- a rule of the proxy or of `cp` quietly weakened by an agent's pull request: the refusals of the done criteria run as automated tests in CI on every pull request, the code that reads hostile input is fuzzed, and my review;
- a required check faked: checks pinned to GitHub Actions as their source, commit statuses refused at the proxy;
- any identity copied out and used elsewhere or after `destroy`: none enters the VM, the proxy adds them (D9);
- the repo's secrets read by a pushed workflow: no `workflow` scope, secrets only in environments that need my approval;
- changes to the production infrastructure (VPS, DNS, Tunnel, Access, cluster): read-only identities; `apply` only from `main`, in an environment that needs my approval, or from my machine while a repo is private ([Work process](#work-process));
- the bot starting the apply workflow: `/dispatches` refused at the proxy, and the workflow waits for my approval and runs only from `main`;
- write credentials read by agent-written code in a pull request workflow: they live only in the protected environment, pull requests only get read-only ones;
- an agent widening its own rights: the config lives outside the sandbox, and the identity-making credentials never enter it;
- a prompt injection kept across `rebuild` through the agents' setup: its folders live outside the sandbox, out of the bot's reach, and what comes back from a sandbox enters them only as a diff I have read ([Agents' setup](#agents-setup));
- a prompt injection kept in a branch the bot pushed, coming back in the next sandbox or in another one: the proxy lets each sandbox push only to its own `bot/<name>-<id>/` branches, `rebuild --purge` deletes them, and `github.repos` keeps each sandbox to its own repos, helped by the instruction never to continue a branch another sandbox created;
- agent-written code reaching my keys, my password manager or the bot account: the CLI runs under its own account of my machine, in its own Windows session, unable to read my data or write a folder on my `PATH` or of a program that starts on its own, from attested CI-built binaries installed by my admin account, and only ever unlocks the CLI's Bitwarden account, which holds neither the bot's password nor its recovery codes, and the bot never signs in there (D11, D13); the repo's other code (hooks, mise, tasks, editor settings) never runs under my account; what that account writes to the quarantine is treated as hostile on my side (no Explorer, my own script, outgoing NTLM limited, WebClient off) ([Isolation](#isolation));
- a sandbox in doubt: `rebuild` from the config, identities rotated; the CLI's account in doubt: the recovery of [Isolation](#isolation);
- a credential left behind by a failed `destroy`: the manifest, and `destroy` run again;
- the collected transcripts read by someone else, on the way out or on my machine: encrypted with `age` to my public key when collected, decrypted only on my side;
- my machine written outside the target, or agent code run on it, through `cp`: links, outside paths, `.git` entries and bare repositories refused on the way out, names normalized first; files Windows acts on when their folder is opened refused too; what comes out read by the CLI itself from a stream, never written to my disk by the runtime first; the transcripts collected through the same checks;
- an attacker's account reached from the sandbox by any method but GET and HEAD (a push to their repo, an upload to their account, a published package): on the identities' hosts and the agents' providers, only the sandbox's own logins pass the proxy, every other form of login stripped; on the agents' telemetry and feature-flag hosts, only the agent's own client key ([Adapters](#adapters)); on the hosts of `network.write`, only `git`'s fetch; elsewhere, reads only; no way out but the proxy ([Network](#network));
- a read turned into a two-way channel (WebSocket, HTTP/2 upgrade, a body): refused off the write list, requests rebuilt by the proxy;
- the bot's account used beyond pushing branches to its fork and opening its pull requests (what it pushes there is public at once, below): only the writes on the proxy's allow-list pass, GraphQL included (in the MVP, `createPullRequest` on an upstream only, D15; after it, each mutation tied to an allowed repo); no repo, fork or gist creation, no invitation, no issue or comment on other repos, pull requests only on the config's upstreams, none of the fork's settings, so nothing there outlives the token;
- on a repo in fork mode, the bot pushing, starting a workflow or merging: it has no role there, and its pull requests' workflows wait for my approval; its comments start no privileged workflow, by the upstream's own rule ([Fork mode](#fork-mode));
- my infrastructure's identifiers published by mistake: every write and every URL checked against the forbidden values at the proxy, before anything is public, a value exempt only toward the services it identifies, GitHub never ([The proxy](#the-proxy));
- the forbidden-values list rebuilt by testing guesses against the proxy's refusals: the first hit stops the sandbox's traffic until I look;
- the proxy sending a credential to another host, or serving another sandbox: destination fixed when the connection opens, host name and server certificate checked, each sandbox told apart (a port and a password per sandbox) ([The proxy](#the-proxy)).

**Not covered** (said plainly):
- everything the sandbox identities allow during the sandbox's life, through the proxy, on the repos of its `github.repos`;
- what read access reveals: the infrastructure's layout (VPS, DNS records, Tunnel and Access settings, cluster resources), useful to an attacker preparing something else; never Kubernetes Secrets, the SSH key or a disk snapshot, though ConfigMaps, pod environment variables and logs can hold secrets;
- data leaked on purpose, encoded so the forbidden-values check misses it: slowly through reads (URLs, and headers within their cap, D15) and through any write on the restricted network, or freely with `network.mode: open`; the proxy's log shows the hosts and the URLs' lengths (the hosts only with `open`), not the data;
- what the agents send their providers: the conversation, with what the agent read (identifiers included), which the forbidden-values check leaves alone;
- uploads the proxy cannot read, in a sandbox whose config lets them through (`network.unreadable`);
- a `network.write` host marked `any: true` (POST, and DELETE for older MCP servers): a way out, with an attacker's login in a header or a query string the proxy does not know;
- an API that acts on a GET (a chat bot's send-message call, say), with an attacker's login in the URL or a header: on reads every header passes within the cap (D15), so it is a way out like any read;
- if a VPN is up on my machine anyway, hosts reachable only through it (public ranges routed through it, names its DNS answers): the proxy refuses addresses by type, not by route ([Isolation](#isolation));
- the account's skills and plugins changed from a sandbox, then downloaded and run as me by my own sessions where they share that account: refused only at the proxy, by undocumented paths (D14);
- with Docker Sandboxes, what the Docker account `sbx` signs in with (one made for it, never mine) allows from inside, should a new version of `sbx` add its login to requests from the sandbox (0.57.0 does not, F1);
- reads leave from my public IP: whatever trusts that IP alone trusts the sandboxes too;
- web pages, issues and repos the agent reads, as a source of prompt injection;
- what Claude runs on Anthropic's servers (connectors, server-side web tools), which reaches the internet whatever the sandbox's network (F2);
- cloud sessions started from inside with my Claude login (`claude --cloud`), refused at the proxy by paths that are undocumented and may change with a Claude Code update (D14); if they open again: with no GitHub connection of mine they only get what the sandbox uploads and, on an organization account, whatever GitHub access the organization gives cloud sessions, if any; each is a way out with the network its environment allows (which the agent can likely change) and uses my subscription's limits; and the account's other sessions can likely be read from the sandbox (`claude --teleport`, F2), with whatever they hold, mine included where they share that account, though messages between sessions are refused;
- an agent's own mistakes on its own work, with no prompt in the way: permission prompts are off by default (F2);
- a gap in the proxy's reading of GitHub's GraphQL: in the MVP, a mutation it takes for a query, or a `createPullRequest` it ties to an upstream by mistake (D15); after it, a mutation or a query it ties to a listed repo by mistake (M5 tests the ones `gh` uses, some it does not, and the bypasses other gates published);
- a dependency of this project compromised upstream, beyond what `govulncheck` and few dependencies catch;
- CI changed without the `workflow` scope: local actions and the scripts workflows call can still be pushed, so secrets stay only in environments limited to `main`, and no workflow runs on artifacts from pull request runs; where the bot is a collaborator, those runs start without my approval, with open internet, so they are a way out (in fork mode they wait for my approval);
- a private repo's `main` on GitHub Free, which has no rulesets: no private repo in the MVP (D15); after it, as decided with collaborator mode ([Later](#later));
- an escape from the VM to the host: a hypervisor flaw, the strongest wall here;
- a flaw in the proxy: it runs on my machine, reads all the sandbox's HTTPS, and shares the CLI's account, so its keychain entries and the forbidden-values list; what such a flaw installs in that account outlives every `rebuild`, until the recovery of [Isolation](#isolation);
- the identity-making credentials, some close to admin (Cloudflare's token creator can create a token with any permission): a flaw in the CLI or the proxy that reaches them at an unlock reaches my accounts;
- transcripts tampered with by root inside the VM before `destroy` collects them;
- what a file copied out does once I open it: it is the agent's work;
- a secret I put in an agent's setup folder (an MCP server's token, say): readable inside, like anything copied in; the CLI only refuses the agents' login files;
- what the bot pushes to its fork, or to a branch of a public repo: public at once, before any review;
- data let out through a write identity, wherever what it writes can be read from outside or runs code with open internet, within what the proxy allows ([Write identities](#write-identities));
- while the sandboxes use the organization account (D14), the organization's admins set Claude Code policy (hooks, environment, permissions, remote control) in every sandbox;
- a branch the bot pushed, readable by any sandbox that lists that repo, until it is purged;
- a break-in on my claude.ai account: every sandbox's sessions, with only its 2FA in the way wherever Require trusted devices is off (on an organization account, the admin's setting; on a personal account, turned on only if F2 shows remote control working with it, D14);
- Claude Code's telemetry and error reporting, left on because remote control needs them: the proxy passes only the feature flags, to Anthropic's own host, a way out within what those calls carry, toward Anthropic's own project as long as the client-key check holds, and refuses the uploads (F2);
- malicious content in a diff or a pull request that I approve: everything merged gets applied, so review is the boundary (helped by the posted `plan`, policy checks and `CODEOWNERS`).

## Repo and publication

- **Public from F0** (changed on 2026-12-19, D4; it was "public at F5").
- Commits with my public contact address (decided on 2026-12-17, rather than GitHub's "noreply" address).
- The bot's commits use its GitHub `noreply` address, set by the GitHub adapter at `create`, never its account's email: that address stays private, and the proxy stops the sandbox on a push carrying a forbidden value.
- Apache-2.0, `SECURITY.md`, `THREAT_MODEL.md`, an example that runs in one command, one issue per missing adapter.
- **No identifiers in the repo**, from the first commit: a forbidden-values check from the list in the configs folder ([Sandbox config](#sandbox-config)), never printing a value, as a hook of mine in my clones (not the repo's pre-commit, [Isolation](#isolation)), and from M7, when the bot writes the commits, at the proxy on every write ([The proxy](#the-proxy)); patterns for IPs and private networks in pre-commit and CI (CI cannot see the list: it is never in the repo, and there is no repository secret); ADRs and issues use placeholders for IPs, host names, ports and zones, and the repo's agent instructions say so.
- Before the first push: my forbidden-values hook and gitleaks in place in my clone, and one reread of the plan for anything personal (account names, my machine), from a written checklist ([publishing-checklist.md](publishing-checklist.md)) that also serves for each ADR, issue and workflow log as it is written, with placeholders. From F0: the rulesets, push protection and secret scanning, private vulnerability reporting, workflows from all external contributors waiting for my approval. No interaction limits: they also block pull requests, the bot's included, since it has no role here; agents act only on issues and comments I wrote and nobody else edited, and limits are kept for a wave of spam.
- CI: actions pinned by SHA, `permissions: contents: read`, never `pull_request_target`, no repository secret, required checks pinned to GitHub Actions as their source. **Tests on every pull request**: `go test -race` on Linux, Windows and macOS (Windows matters most: names, file permissions, Mark of the Web); the proxy's and `cp`'s rules as automated tests, the refusals of M2 to M5's done criteria against fake upstreams, so a change that weakens a rule fails; short fuzz runs (Go's own fuzzing) on the code that reads hostile input (the `tar` stream, names, addresses, the forbidden-values decoding, GraphQL, `git`'s packs), longer ones nightly; CodeQL; Dependabot for Go modules and the actions' pinned SHAs (its `go.mod` pull requests wait for my label like any other). Free on a public repo. Builds for Windows, macOS and Linux, released only from tags I create, by a job behind my approval that attests the binaries; immutable releases, so a release's files and tag cannot change once published; on my machine, a binary is installed only once its attestation is checked.
- **This project's own supply chain**: the release job pins Go and its build tools in its workflow file, which the bot cannot change (no `workflow` scope), and runs `go build` itself with `GOFLAGS=-mod=readonly`, `GOWORK=off` and `GOTOOLCHAIN=local`, never mise or `task`, whose files an agent's pull request can change (mise can install a binary from any release or URL); a check fails any pull request touching the dependencies (`go.mod`, `go.sum`, `go.work`, `vendor/`), the tools and tasks (`.mise.toml`, `Taskfile.yml`) or the checks and their settings (`.pre-commit-config.yaml`, `.github/`, `scripts/`, `tools/`) until I add a label, which the bot cannot add (no role); `govulncheck` in CI; few dependencies.

## Overview

| Stage | Outcome | Issues | Effort |
|---|---|---|---|
| 1. Foundations | A public repo from the start, the risky points settled, its threat model and release path | F0 to F5 | 7.5 d (8 d with Multipass) |
| 2. MVP | A restricted sandbox on my PC that this project's agents work in | M1 to M8 | 13.25 d |
| 3. Infrastructure identities | Read-only Cloudflare and OVH through the proxy, then Kubernetes | I1, I2 (I3 once a cluster exists) | 2.75 d (+ 0.75 d) |
| **Total** | | **16 issues** (+ I3) | **~23.5 d** |

Stage 2 is costed for Docker Sandboxes since 2026-12-26 (Multipass: 1 d more, an image to write and a network rule on my machine). This project's proxy is needed in both cases ([The proxy](#the-proxy)), so F1 had two cases: Docker Sandboxes with this project's proxy as its only way out, **chosen on 2026-12-23** ([ADR 0001](adr/0001-runtime.md)), or Multipass. On 2026-12-22, F1's trial moved the Claude login from Docker Sandboxes' proxy to this one: F2 and M4 +0.25 d each with Docker Sandboxes, 23.5 d before it. Re-estimated on 2026-12-21 after D15 (fork mode only in the MVP, GraphQL writes refused but `createPullRequest`, headers on reads capped rather than listed: F3 −0.5 d, M3 −0.25 d, M4 −0.5 d, M5 −0.75 d): 25.5 to 27 d before it.

## Critical path

```
F0 → F1 → F2 → F3 → F4 → M1 → M2 → M3 → M4 → M5 → M6 → M7 → M8 → I1 → I2
I3 once a cluster of mine exists.
F5 before M7 (in parallel with M1 to M6).
Stage 2's issues filed from the ADRs of F1 and F2, what needs the GitHub token from F3's.
```

## Stage 1: foundations

F0 creates the repo that holds this plan and its issues, public from the start (D4). The trials need only scratch folders, the CLI's account, the bot's test tokens and the scratch repo F3 creates; their ADRs are committed once I have approved them, written with placeholders like everything else in the repo.

### F0 Name, public repo and bot account

**Goal**: what every later issue needs: a name, a public repo to hold the issues, protected from its first push, and the bot account the trials use.

**Tasks**
- [x] Choose the name (D5): `keyless-agent-vm`.
- [x] Before the first push: my clone of the private config repo (the future configs folder) holding the forbidden-values list, git-ignored ([Sandbox config](#sandbox-config)); in my clone of the new repo, my public contact address as `user.email` in its local git config, and `core.hooksPath` set to my hooks folder, whose hook runs the forbidden-values check and gitleaks; this file reread for anything personal (account names, my machine) from the written checklist ([Repo and publication](#repo-and-publication)).
- [x] A public repo under that name, holding this file as `docs/plan.md` (copied in as a new file, never with the history of the private repo it was written in), the written checklist as `docs/publishing-checklist.md`, Apache-2.0, `SECURITY.md`, and a README that says it is built for my own use and shared as is, with no support promised, and at an early stage with nothing to use yet; its stages as milestones, and the issues of stages 1 and 3 (stage 2's are filed from the ADRs of F1 to F3, which may rewrite them).
- [x] Its settings from the start: on `main`, pull request with one approval, code-owner review (`CODEOWNERS` with `* @me`), stale approvals dismissed, the last push approved, required checks (pinned to GitHub Actions) added once F4's CI exists, me (repo admin) in the bypass list, never used on a bot's pull request; force push and deletion blocked in a second ruleset with no bypass; on `v*` tags, creation, update and deletion by me only; push protection and secret scanning; private vulnerability reporting; Actions' approval setting on **"Require approval for all external contributors"**, not the default for first-time contributors, after which a bot whose pull request was merged would run workflows without approval; no interaction limits.
- [x] The CLI's own standard account of my machine (D13), used by switching user, unable to read my data (profile, other drives, public folders such as `C:\Users\Public` and `ProgramData`) or to write a folder on my `PATH` or of a program that starts on its own; the trials and stage 2 run under it.
- [x] The CLI's Bitwarden account (D11).
- [x] The Claude account the sandboxes use for now (D14): the organization account, with remote control on; its connectors listed, those I linked disconnected, the organization's own asked about with its admin (turned off for my seat if it can be); its GitHub connection checked, what I linked removed; asked of the admin: whether a Claude Code policy is set for the organization and what it sets, whether trusted devices are required, and whether cloud sessions can be turned off for my seat without turning remote control off; its cloud environments set to no network where I can; the admin's answers noted in my private config repo.
- [x] Bot account: a second GitHub account (one machine account per person is allowed), 2FA, password and recovery codes in my password manager (D11), codes from the authenticator app; its email notifications off.

**Done when**: the name is recorded in D5; the repo exists, public, with `docs/plan.md`, `docs/publishing-checklist.md`, its licence, `SECURITY.md`, `CODEOWNERS`, the README, the milestones, and the issues of stages 1 and 3; my clone's `user.email` is my public contact address; a commit holding an identifier from the forbidden list or a fake secret is blocked by my hook; the rulesets and the approval setting, read through the API, match the list, and push protection, secret scanning and private vulnerability reporting are on; the CLI's account exists, standard, and `accesschk` for it, from my account, finds none of my data readable, on any drive, apart from the shared folders it is meant to read (configs, inbox, hand-over) once they exist, and no folder on my `PATH` or of a program that starts on its own writable, and a try as it confirms it; the CLI's Bitwarden account exists; the Claude account shows no connector or GitHub connection of mine, the admin's answers are noted in my private config repo, and remote control runs, with Claude Code's telemetry and error reporting left on, which it needs; the bot signs in with 2FA, and its password and recovery codes sit only in my password manager.

**Effort**: 0.75 d

### F1 Decision: runtime (Docker Sandboxes trial, Multipass fallback)

**Goal**: adopt Docker Sandboxes if it gives the sandbox on my PC, rather than build around a plain VM; otherwise check that Multipass does. A criterion marked **(must)** that Docker Sandboxes fails sends the choice to Multipass; the others are measured, not passed or failed. This project's proxy is needed with either runtime ([The proxy](#the-proxy)), so F1 checks that Docker Sandboxes can make it the only way out, not that its own proxy can replace it (changed on 2026-12-19, and on 2026-12-22 for how).

**Docker Sandboxes**, measured on my PC:
- [x] **(must)** installs: the Windows Hypervisor Platform feature, a Docker account made for this use, never mine, no Docker Desktop; used from the CLI's account (F0), in its own session (D13);
- [x] **(must)** nothing of my machine shared: a mountless sandbox (no host folder) works with the repo cloned inside; SSH agent forwarding off (`ssh-add -l` inside finds no agent); the skills store, and any other store, shared neither with my machine nor with another sandbox; no MCP server of my machine reachable from inside;
- [x] RAM, CPU and disk, idle and with Claude Code and Docker running, against [Size and host](#size-and-host); whether its sandboxes can be stored on another drive (Docker's share measured inside the VM only; no documented setting for another drive on Windows);
- [x] **(must)** full control: root, installing packages, its own Docker daemon; a k3d cluster starts; mise, then `mise install` of a test `.mise.toml` pinning heavy tools (Terraform, kubectl, Helm, Ansible, `task`), through the sandbox's network;
- [x] **(must)** Claude Code: its login held by my proxy, one per sandbox, none kept by `sbx`, and `claude remote-control` reachable from claude.ai and the phone (with F2);
- [x] **(must)** a proxy of mine on my machine as the sandbox's only way out (for the trials, mitmproxy, free, with a short script that adds a credential and replaces a login sent from inside; F2 and F3 reuse it): every destination refused by `sbx`'s network rules but my proxy's port, with its own proxy off the path (changed on 2026-12-22: its upstream proxy setting, tried first, fails, [The proxy](#the-proxy)); my proxy's certificate authority trusted inside; root unable to bypass it; containers inside the sandbox going through it too; no outside name resolved from inside; the Claude login held by my proxy and added on the way (with F2), an API key sent from inside replaced; with my proxy stopped, the traffic refused rather than sent direct; what `sbx` logs;
- [x] **(must)** two sandboxes with different identities, each reaching only its own port of my proxy, still after `sbx daemon restart` and a reboot of my machine;
- [x] **(must)** what the sandbox reaches on my side: nothing but my proxy's port (host ports, local network, over IPv4 and IPv6), and two sandboxes unable to reach each other, still after a reboot of my machine; the same with `network.mode: open`, which goes through my proxy too (changed on 2026-12-23: as a direct way out, no set of `sbx` rules was enough);
- [x] **(must)** a sandbox that runs with no session open: built from a file with no interactive step (my proxy's certificate authority trusted, the managed settings; the DNS resolver left to M1), started detached, `claude remote-control` started in it from outside and running with nobody attached, started again when it exits;
- [x] lifecycle: two named sandboxes side by side, state kept across stop and start, removal; a terminal into a running sandbox; copying a file in (`sbx`'s own command, if it has one), and a `tar` stream out through its command execution; what its commands report from outside about a sandbox's mounts, SSH agent forwarding, stores and proxy, for the self-test;
- [x] whether `sbx` adds its Docker login to requests from inside (Docker Hub pulls), and what a sandbox could do with it: if it does, it is the login of that dedicated account, never mine, and the threat model says what it allows;
- [x] free for my use under Docker's terms, and which telemetry it sends.

**Multipass**, only if Docker Sandboxes fails a **(must)** criterion (not run):
- [ ] installs with its default driver, without Docker Desktop or Hyper-V; used from the CLI's account (F0), in its own session;
- [ ] RAM, CPU and disk, idle and with Docker and Claude Code running; its VMs stored on another drive;
- [ ] a named VM from a cloud-init file, with Docker inside; a k3d cluster starts;
- [ ] no host folder mounted, none of my files reachable from the VM, and privileged mounts impossible to turn on from the standard account; `multipass info` showing the mounts from outside, for the self-test;
- [ ] the restricted network's rule: a rule on my machine, set from an admin account, that blocks all the VM's direct traffic but one port of my machine (the proxy), over IPv4 and IPv6, so that my machine, my local network and the other VMs are out of reach (checked from VM to VM, since VMs on one virtual switch may bypass a rule on my machine) and the proxy is the only way out, still after a reboot of my machine; otherwise the restricted network needs Docker Sandboxes;
- [ ] `stop`, `start` and delete times; state kept across `stop`; `transfer` in, and a `tar` stream out through `exec`.

**Quick look** (half an hour): Lima's Windows drivers and microsandbox, in case one of them caught up since 2026-12-18: neither had on 2026-12-23.

**Done when**: an ADR records each criterion's result with the numbers (what the sandboxes use, not my machine's specs: the repo is public), and the choice between the two cases of the [Overview](#overview); stage 2's issues are filed from it once F2's and F3's ADRs are in too. If Docker Sandboxes fails a (must) and Multipass has no such rule either, the restricted network cannot be enforced: the ADR says so, and I decide then between stopping here and running on the open network with that risk in the threat model. macOS and Linux are documented as untested until CI or a contributor runs them.

**Effort**: 1.75 d, 2.25 d if Multipass is needed

### F2 Decision: agents in the VM

**Goal**: know how the agents log in and stay reachable before building around them.

**Done on 2026-12-26**: [ADR 0002](adr/0002-agents.md). Three points were not shown: a message refused on the receiving side (none left the sender), `claude --cloud` and `claude --teleport` past Claude Code's first start (the calls behind them are refused; tested again in M4), and the modes the app offers. The question to Anthropic's support is still open and blocks nothing.

**Tasks**
- [x] Claude Code: subscription login from the VM's terminal; `claude remote-control` in `tmux` from `~/work`, in `same-dir` mode, started from outside through the runtime's command execution (never at boot), its first-run confirmation and its need for a terminal; reachable from claude.ai and the phone; back after more than 10 minutes without network (started again by the sandbox's own script); with telemetry and error reporting left on, since `DISABLE_TELEMETRY`, `DISABLE_ERROR_REPORTING` and `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` each turn remote control off (found in F0): the hosts and calls they use and the client key those calls carry, and whether remote control still works with the proxy passing only the feature-flag calls and refusing the uploads.
- [x] Where the login is stored in the VM, its lifetime, how to revoke it (logout, list of sessions on claude.ai); whether the test proxy can hold it and replace a login sent from inside. Where `/login` completes, since `create` runs in the CLI's Windows session: its URL opened on the phone or in my own session and the code typed back, so no claude.ai session is left in a browser under the CLI's account.
- [x] Two sandboxes share no Claude state: one's memory, history and settings are not visible in the other (with Docker Sandboxes, also what `sbx` itself keeps on the host); what one sandbox's login can read of another's sessions and of mine (`claude --teleport`), since they share one account.
- [ ] Cross-session messages ([Agents](#agents-terminal-and-remote-control)): with the managed settings in place in two sandboxes, and messages from other sessions refused in a remote-control session of mine, a `SendMessage` from one sandbox reaches neither the other sandbox nor my session, `ListAgents` and `SendMessage` are refused, and no skill or plugin of the account is downloaded; then again with the sender's managed settings removed as root, so the message does leave: the other sandbox and my session refuse it on their side.
- [x] claude.ai connectors: none in `/mcp` inside the sandbox with `disableClaudeAiConnectors` in the managed settings, in remote-control sessions too; what comes back when root removes the setting.
- [x] The tools Claude Code runs on Anthropic's servers (web search, web fetch, connectors): which reach the internet from there, and which can be turned off.
- [ ] The question to Anthropic's support: whether a Pro or Max account can turn cloud sessions off (for D14's personal account).
- [ ] Claude Code's cloud sessions ([Agents](#agents-terminal-and-remote-control)): first the account's GitHub connection as F0 left it (claude.ai's connectors, the Claude GitHub App, the `gh` token `/web-setup` sent) and its cloud environments set to no network; then, from inside the sandbox through the proxy, `claude --cloud` in a folder whose remote is a private repo of mine, `claude -p … --cloud <id>` into an existing session, and `claude --teleport`: what each reaches, whether a push lands anywhere; and the paths the proxy logs for each and for remote control, to see whether the proxy can refuse the first without breaking the second.
- [x] Confining the Claude login (D14): from the proxy's log, the hosts and paths that Claude Code's own work and remote control use, over a session started from the app, a task, a restart and a network loss; then the test proxy adding the login only there and refusing Anthropic's other paths: Claude Code and remote control still work, while a connector's call, `claude --cloud`, `claude --teleport`, the list of my other sessions and a change to the account's skills or plugins are refused, also with the sandbox's managed settings removed as root. If they cannot be told apart, D14's fallback: a personal account. The confinement counts only with the login held outside the VM (by the test proxy, with its refresh); a login inside the VM is one that cannot be confined. With the organization account, also: `/status` in a sandbox names the managed source in force and the skipped ones, the settings that matter still apply from the local and user settings ([Agents](#agents-terminal-and-remote-control)), and the organization policy's fetch is among the measured paths.
- [x] Claude Code's user-level setup ([Agents' setup](#agents-setup)): a `~/.claude` holding `CLAUDE.md`, `settings.json`, a skill and a hook, copied in before the start, is used by remote-control sessions; where user-level MCP servers live (`~/.claude.json`, beside its state) and how the adapter adds them from a file; the managed settings override `settings.json`.
- [x] Seen in F1 (2026-12-23): the real secrets that remote control puts in the VM (a trusted device's token, its connection's key, a session token), held by the proxy too or accepted in the ADR; the MCP servers a remote session gets from Anthropic's side, one of which offers tools to create sessions and triggers on the account: refused at the proxy, with remote control still working.
- [x] Permission modes under remote control: which ones a session started from the app accepts (prompts, edits accepted, prompts off), how a prompt shows on the phone, and whether prompts off is accepted for the agent user with passwordless `sudo`.

**Done when**: an ADR records Claude Code's login and start-up procedure (where `/login` completes, the telemetry and error-reporting calls the proxy passes and those it refuses, and the client key they carry, the restart after a network loss), what stays on disk, how it is revoked at `destroy`, what remote control gives, that two sandboxes share no Claude state on disk, what one reads of another's sessions or mine, that a message from one sandbox reaches neither another nor a session of mine, even with the sender's settings removed, that no connector shows in a sandbox, the tools that run on Anthropic's side, what a cloud session started from inside reaches with no GitHub connection, whether the proxy confines the Claude login to Claude Code's own work and remote control with the login held outside the VM, which managed source applies in a sandbox on the organization account, and so whether the sandboxes keep that account (D14), the user-level setup Claude Code reads and how MCP servers are added, and the permission modes that work under remote control, with the one recommended for sandboxes. Codex is out of this trial (postponed on 2026-12-18).

**Effort**: 2 d (1.75 d before 2026-12-22, when the test proxy had to hold the Claude login only with Multipass)

### F3 Decision: GitHub identity

**Goal**: an identity per sandbox that can push branches and open pull requests, and nothing more.

**Tasks**
- [ ] A public scratch repo, reused by M3, M4, M5, M7 and I1: the **upstream** one, where the bot (F0) has no role and works from its fork. The **collaborator** one and its rulesets wait for collaborator mode ([Later](#later), D15).
- [ ] Per-sandbox token, compare:
  - a **classic token**, `repo` scope **without `workflow`**, one per sandbox, named after it, with an expiry: created and revoked by hand in the bot's settings (no API creates personal tokens); whether `public_repo` is enough in fork mode, which would reach no private repo at all (D15);
  - a **fine-grained token**: check whether it can push to the bot's fork and open a pull request on an upstream where the bot has no role (GitHub's docs list contributing to such repos as a gap);
  - **`gh auth login` by device code** as the bot, run on my machine and its token handed to the proxy: which scopes, whether `workflow` can be left out, how to revoke one sandbox without the others.

  No SSH key per sandbox: it would sit inside the VM (D9).
- [ ] The chosen token through F1's test proxy (the sandbox's only way out): `git` over HTTPS and `gh` work, the token appears nowhere in the VM.
- [ ] Workflows: the token cannot push a file under `.github/workflows/`; the repo's secrets live in environments that need my approval, never at repo level.
- [ ] [Fork mode](#fork-mode), on the upstream scratch repo: its fork made by hand; a pull request from the fork, "Allow edits by maintainers" on, its workflows waiting for my approval (approval required for all external contributors); the token scope it needs; `git` and `gh` working with the fork and its upstream through the proxy. Then a workflow changed on the upstream's `main`: whether GitHub's fork sync (`merge-upstream`) works with the bot's token through the proxy, otherwise the manual sync as the bot, in my session ([Fork mode](#fork-mode)); and a comment from the bot on its pull request, against a test `issue_comment` workflow on the upstream that checks the commenter's permission.

**Done when**: an ADR records the choice, the per-sandbox token procedure and fork mode; with the chosen identity added by a proxy, the token appears nowhere in the VM, and pushing a branch to the fork and opening a pull request on the upstream work; pushing a workflow file is refused; a revoked token returns 401; a pull request from the bot's fork runs its workflows only after my approval, and pushing a branch or a tag to the upstream, starting a workflow and merging are refused as the bot, and on a pull request I opened its approval does not count; after a workflow changes on the upstream's `main`, the bot syncs its fork by the recorded route and pushes a branch; the bot's comment leaves the test `issue_comment` workflow doing nothing privileged.

**Effort**: 1 d (1.5 d before D15 moved collaborator mode to [Later](#later))

### F4 Repo skeleton, threat model and config format

**Goal**: a repo that rejects obvious mistakes from the first commit, and the threat model before the code.

**Layout** (proposed on 2026-12-18; M1 to M8 fill it):

```
keyless-agent-vm/
├── cmd/keyless-agent-vm/                    the CLI: create, list, shell, attach, cp, stop, start, rebuild, destroy (M2), resume (M3)
├── internal/
│   ├── config/                    reads and validates <name>.yaml and the CLI's settings
│   ├── runtime/                   dockersandboxes or multipass, whichever F1 picks (M2)
│   ├── agent/                     claudecode: install (M1), login (M4), its setup and remote control after the self-test (M6); codex later
│   ├── secrets/                   bitwarden: the identity-making credentials, at create, destroy and a renewing start (I1)
│   ├── proxy/                     the proxy, the restricted network and the forbidden-values check (M3)
│   └── identity/                  github (M4), cloudflare (I1), ovh (I2), kubernetes (I3)
├── image/                         the base: an sbx kit (M1); the script, never started at boot,
│                                  that runs tmux and claude remote-control; the proxy's address and certificate
├── schema/sandbox.schema.json     the config format
├── examples/dev.yaml
├── examples/settings.yaml         the CLI's own settings
├── tools/addrcheck/               refuses real IP addresses, in the hooks and in CI
├── docs/
│   ├── plan.md                    this file, copied in at F0
│   ├── publishing-checklist.md    what never goes public, and the placeholders (F0)
│   └── adr/                       F1 runtime, F2 agents, F3 GitHub identity…
├── README.md  CONTRIBUTING.md  SECURITY.md  THREAT_MODEL.md  LICENSE (Apache-2.0)
├── AGENTS.md  CLAUDE.md           the agents' instructions (M7, first version with F4)
├── .mise.toml  Taskfile.yml  .pre-commit-config.yaml
├── .github/CODEOWNERS             every file needs my review (F0)
└── .github/workflows/             hooks, tests, gitleaks, zizmor; binaries for Windows, macOS, Linux
```

`runtime/`, `agent/`, `identity/` and `secrets/` hold one adapter per runtime, agent, service or secret store ([Adapters](#adapters)): the entry point for contributors.

**Never in the repo**:
- **My real sandbox configs**: on my machine or in a private config repo, so an agent working on this repo cannot widen the rights of its own next sandbox. The example uses placeholders.
- **Credentials and real infrastructure identifiers**: no token, zone name, IP, port, host name or OVH service name; the forbidden-values check catches them ([Repo and publication](#repo-and-publication)).
- **Transcripts and logs**: collected at `destroy`, encrypted with `age`, kept on my machine.
- **Other repos' tools**: each brings its own `.mise.toml` ([Tools](#tools)).

**Tasks**
- [ ] In F0's repo: the layout above; the ADRs of F1 to F3, and ADR 0000 recording D1 to D15 so issues can cite them.
- [x] Go module, `Taskfile` (`task lint`, `task test`), `mise` for tool versions, `pre-commit` (gitleaks, `gofmt`, `golangci-lint`, actionlint, yamllint, and a check for IP addresses and private networks: a gitleaks rule or a short script); my hook of F0 ([Isolation](#isolation)) also runs `pre-commit run` until M7 (git runs no other hook once `core.hooksPath` is set, and pre-commit refuses to install there; from M7 no repo hook runs in my clones, and the repo's hooks run in CI and in the sandboxes).
- [x] Pull request workflow: the same hooks, gitleaks, zizmor, `govulncheck`; `go test -race` on Linux, Windows and macOS; short fuzz runs of the fuzz targets that exist, and a nightly workflow with longer ones; a check that fails a pull request touching the dependencies, the tools and tasks, or the checks and their settings until I add a label, again after each push ([Repo and publication](#repo-and-publication)); actions pinned by SHA; Actions settings: SHA pinning enforced (on since 2026-12-24), `GITHUB_TOKEN` read-only, Actions not allowed to approve pull requests; no workflow started by comments or reviews (`issue_comment`, `pull_request_review`, `workflow_run`).
- [x] CodeQL for Go (code scanning, free on a public repo); Dependabot for Go modules and GitHub Actions, its pull requests pinned by SHA like the rest.
- [x] Once these checks exist, F0's `main` ruleset requires them (the hooks, the tests on the three OSes, the label check, gitleaks, zizmor, CodeQL), pinned to GitHub Actions.
- [ ] `THREAT_MODEL.md` from the outline above and the trials' results.
- [ ] Config format: JSON schema (`agents` with each adapter's own schema, `instructions`, `network` with `write` and its `any` entries, `unreadable` and `mode`, `lifetime`, identities, `github.repos` (required) and `upstreams`, `state`) and an example; the CLI's settings (the `age` public key, the path of the forbidden-values list, the shared folders); the forbidden-values list in the configs folder, git-ignored ([Sandbox config](#sandbox-config)); the `age` key pair made, its private key in my password manager, never in the CLI's account.

**Done when**
- CI is green on the skeleton, its tests run on the three OSes, and the nightly fuzz workflow runs; a commit with a fake secret is blocked by my hook, through the repo's pre-commit; a pull request with a fake secret or a private IP is blocked by CI, and one changing `go.mod` fails until I add the label;
- in the config repo, the forbidden-values list is git-ignored and in none of the tracked files;
- the Actions settings, read through the API, match the list; CodeQL has run on `main`; Dependabot is on for both ecosystems;
- the `main` ruleset, read through the API, requires those checks, and a pull request with a red check cannot be merged without my bypass;
- ADR 0000 and the ADRs of F1 to F3 are in the repo; the `age` public key is in the CLI's settings, its private key only in my password manager;
- the example config validates against the schema, and an unknown key, at the top or under an agent, is refused, as is a GitHub identity without `repos`;
- `THREAT_MODEL.md` covers every asset and item of the outline.

**Effort**: 1.5 d

### F5 Release and install

Before M7, in parallel with M1 to M6: from M7 on, agents work on this repo from the bot's fork, and only release binaries of it run under the CLI's account. The repo itself is public and protected since F0 (D4).

**Tasks**
- [ ] No role for the bot on this repo ([Fork mode](#fork-mode), decided on 2026-12-19): its fork made by hand, signed in as the bot.
- [ ] Release workflow: started only by a `v*` tag (no `workflow_dispatch`), its job in an environment that needs my approval (`release`, made on 2026-12-24 before the workflow, since GitHub makes a missing one with no protection; `v*` tags only), Go and its build tools pinned in the workflow file and `go build` run directly with `GOFLAGS=-mod=readonly`, `GOWORK=off` and `GOTOOLCHAIN=local`, never mise or `task` ([Repo and publication](#repo-and-publication)), building the three binaries with an artifact attestation; immutable releases on (available here, and on since 2026-12-24), so the release is made as a draft, its files attached, then published.
- [ ] The install script my admin account runs, kept in my own scripts folder outside every repo ([Isolation](#isolation)): it downloads a release's binary, checks its attestation without any login of mine (`gh attestation verify` with `--repo`, `--signer-workflow`, `--source-ref refs/tags/v…` and `--deny-self-hosted-runners`, or offline with the bundle and GitHub's trusted root, `--bundle` and `--custom-trusted-root`), and installs that same file. Tried on 2026-12-24 on a public release: only the offline way works without a login, so the release carries its attestation's bundle as a file; a changed file, another workflow and another ref were refused.

**Done when**: as the bot, pushing a branch or a `v*` tag, approving in a way that counts, merging, creating or editing a release and posting a commit status are refused, and a pull request from its fork runs workflows only after my approval; a first `v*` tag builds attested binaries after my approval, and its release's files can no longer change; the install script refuses a binary built by another workflow.

**Effort**: 0.5 d

## Stage 2: MVP

Rewritten on 2026-12-26 for Docker Sandboxes ([ADR 0001](adr/0001-runtime.md)) and from F2 ([ADR 0002](adr/0002-agents.md)). What depends on the GitHub token still waits for F3's ADR. The parts that the trials could not change were built first, from 2026-12-24: each entry says what is merged.

### M1 Sandbox setup (an `sbx` kit)

**Tasks**
- [ ] The base: Docker Sandboxes' own `shell` template, pinned by digest, which brings the agent user with passwordless `sudo`, Docker and `git`; `tmux` added. No image to build. The agent installs what each repo asks for ([Tools](#tools)).
- [ ] The setup of the VM, written by the CLI from the config through the runtime's command execution, safe to run again at each `start`, and starting no agent: the proxy's address and certificate authority for everything inside (the system's trust store; `HTTPS_PROXY` and `HTTP_PROXY`, apt's plain-HTTP mirrors included; `NO_PROXY` for the VM's own addresses; Node, Python, Go; Docker's daemon and the containers it starts); the tools that pin certificates listed.
- [ ] DNS answered inside the VM with made-up addresses ([Network](#network)).
- [ ] The configured agents on top, at pinned versions checked against their published checksum, and only them (Claude Code for the MVP). In Claude Code's managed settings: claude.ai connectors turned off, messages from other sessions refused, peer machines isolated, `SendMessage` and `ListAgents` denied, the account's skills and plugins not downloaded, its updater off (`DISABLE_UPDATES`). With the organization account, `crossSessionInbound: refuse` also in `~/work/.claude/settings.local.json`, and the deny rules and `isolatePeerMachines` in the user settings ([Agents](#agents-terminal-and-remote-control)). None of `DISABLE_TELEMETRY`, `DISABLE_ERROR_REPORTING` and `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, which each turn remote control off; the proxy refuses the uploads (F2).
- [ ] No mount and nothing copied from the host but these files.

**Done when**: through the proxy, a VM made from the example config runs `docker run hello-world` and `git`, and `claude --version` gives the pinned version only when the config lists Claude Code; Claude Code's managed settings file holds the settings listed above, and on the organization account the local and user settings too; none of the three telemetry switches is set, and Claude Code does not update itself (what needs a Claude login is checked in M6, once M4's login exists); with F1's test `.mise.toml` copied in, mise installed and `mise install` run, a k3d cluster starts; the setup run twice changes nothing the second time; start time measured.

**Effort**: 1 d (1.5 d with Multipass)

### M2 CLI: lifecycle

**Merged on 2026-12-25** (pull request 13): the lifecycle's logic, the manifest, `cp`'s checks and the encrypted collection, tested with a stand-in for the runtime. Left: the adapter and the commands.

**Tasks**
- [ ] Go binary for Windows, macOS and Linux; the Docker Sandboxes adapter, driving `sbx` with its version pinned: SSH forwarding and the skills store off, everything refused by default, one rule for the sandbox's own proxy port, `TEMP` on a short folder of the CLI's account ([ADR 0001](adr/0001-runtime.md)); `create` refuses a config the adapter says it cannot honor.
- [ ] `create`, `list`, `shell`, `attach`, `stop`, `start`, `rebuild`, `destroy`; the config read from the configs folder only.
- [ ] The shared folders ([Isolation](#isolation)): configs, inbox, hand-over and quarantine, outside both profiles and off any `PATH`, each with its one-way access rule.
- [ ] The manifest ([Lifecycle](#lifecycle)): the VM its first entry, each resource written before it is created; `destroy` resumes from it; `list` shows what a failed `destroy` left.
- [ ] `cp` both ways, with the checks of [File transfer](#file-transfer) (bare repositories and `.git` files included), in from the inbox (a file that looks like a credential refused), out to the quarantine through a `tar` stream the CLI reads itself, never the runtime's copy; fuzz targets for the `tar` reader and the name normalization.
- [ ] My side of the quarantine ([Isolation](#isolation)): my check script, in my hooks folder outside every repo, which lists it, refuses what `cp` should have refused, decrypts the transcripts and escapes their control characters; my git config's `safe.directory` free of `*`; outgoing NTLM limited to an exception list, outgoing TCP 445 to the internet blocked, the WebClient service off.
- [ ] `destroy`: refuses while work is unpushed in `~/work` (unless `--force`); collects the agents' transcripts through `cp`'s checks on the way out, encrypted with `age` to my public key, into the quarantine (the proxy's log joins them in M3); deletes the VM last, and not if the collection failed.

**Done when**: on my PC, two sandboxes run side by side; a config the runtime cannot honor is refused at `create`, and so is a runtime version other than the pinned one; a file copied in and back out arrives intact, and a file holding a GitHub token's pattern is refused on the way in; on the way out, a link, a path outside the target, a `.git` folder or file and its other spellings (`.GIT`, `.git.`, `GIT~1`, `.git::$INDEX_ALLOCATION`), a folder holding a bare repository, and a `.lnk`, `.url` or `desktop.ini` are refused before anything is written to my disk, and a copied file carries the Mark of the Web; a transcript that is a symbolic link is not collected; as the CLI's account the configs folder cannot be written and no file can be created in the inbox or the hand-over folder, and as me the quarantine can be read but not written; my check script refuses a `.url` file put in the quarantine from the CLI's account; an outgoing NTLM login and an SMB connection to an outside server are refused, the WebClient service is stopped and disabled, and `git config --get-all safe.directory` holds no `*`; the fuzz targets run in CI; `rebuild` gives a fresh VM from the same config, `shell` opens a terminal in it, and `list` shows what a failed `destroy` left; a full cycle (`create`, work, `stop`, `start`, `destroy`) keeps the state across `stop`; `destroy` with an unpushed commit or a stash stops and says so; the transcripts it collects decrypt with my private key, and a collection that fails keeps the VM; a `destroy` killed after the collection and before the VM's deletion, then run again, finishes, with nothing left in the manifest; CI builds the three binaries.

**Effort**: 3.25 d

### M3 The proxy and the restricted network

**Merged on 2026-12-25** (pull request 12): the proxy itself, my side's addresses and the forbidden-values check, tested against fake servers. Left: the process that runs it for a sandbox, `resume`, my public addresses looked up, and the checks from a real sandbox.

**Tasks**
- [ ] The proxy and its keychain entries under the CLI's account (F0), kept running in its disconnected session ([Isolation](#isolation), D13); LLMNR, NetBIOS and mDNS off and WPAD auto-detection off on my machine.
- [ ] The proxy, as [The proxy](#the-proxy) describes: started and stopped with the sandbox, and by `start` after a reboot of my machine; listening only on my machine's loopback, one port and one password per sandbox; credentials added on their hosts only, every login sent from inside stripped; headers on reads capped in total size and checked against the forbidden values, allow-lists on the identities' hosts, the agents' providers and `network.write` (D15), other headers dropped there; addresses of my side refused, named or resolved, my public IPv4 (looked up at `start` and on change) and my IPv6 prefixes included, an IPv4 inside an IPv6 address checked as itself; plain HTTP handled too; every write and URL checked against the forbidden values, each entry's services exempt, a hit stopping the sandbox's traffic until `resume`; the destination fixed when the connection opens, the TLS server name and each request's host matched to it; requests rebuilt, upgrades and bodies refused off the write list, headers capped; only its own sandbox accepted; the self-test's reserved name answered by the proxy itself; a metadata-only log, with paths on the identities' hosts; stopped first by `destroy`, which collects its log.
- [ ] The proxy's speed: leaf certificates (ECDSA) made once per host and cached; connections to servers reused; streamed responses (server-sent events, chunked) passed on as they arrive, never held until the end; the headers that keep downloads compressed and resumable (`Accept-Encoding`, `Range`, `If-None-Match`, `If-Modified-Since`) kept by the header rules.
- [ ] The restricted network ([Network](#network)): `sbx`'s network rules, which leave the VM only its own port of the proxy; reads anywhere, with their caps; writes only to the write identities' hosts, the agents' providers and `network.write` (`git`'s fetch only, unless `any: true`); `resume` in the CLI; `create` refuses a `network.write` entry that names a host of an identity or of an agent's provider, or one of my side.
- [ ] The refusals of the done criteria below as automated tests against fake upstreams, run in CI on every pull request; fuzz targets for address parsing (IPv4 inside IPv6 included) and the forbidden-values decoding. `network.mode: open` as the exception, in the proxy only: the runtime's rules and the block on my side kept.

**Done when**, from a sandbox:
- `git clone` of a public repo from a host in `network.write`, `apt-get update`, `mise install`, `npm install`, `pip install`, `go mod download`, `docker pull` and a k3d cluster work through the proxy;
- `docker pull` of a large image and `npm install` of a project take at most 10% longer through the proxy than from a scratch sandbox whose `sbx` rules let it reach those hosts directly (median of three runs each); a stream of server-sent events from a test server reaches the sandbox event by event, not all at the end, as Claude Code's answers must;
- a POST to a host outside the write list, a WebSocket to an echo server off the list, a GET with a chunked body, and a request whose host differs from the connection's destination (HTTP/2 included) are refused; a DNS query gets a made-up address and reaches no outside resolver;
- through the proxy, a GET to `127.0.0.1`, `0.0.0.0`, `[::1]`, `[::]`, `2130706433`, the router (its local address, its global IPv6 address and the public IPv4), `[::ffff:127.0.0.1]`, `[::127.0.0.1]`, my public IPv4 written in NAT64 and 6to4 form, a name that resolves to `127.0.0.1` and another sandbox's address is refused; a server with a self-signed certificate is refused;
- a body or a URL holding a forbidden value, plain, in base64 or in another case, is refused with a message that does not name it, the sandbox's next request is refused too until `resume`, and the value is nowhere in the log; the same value sent to a service its entry names passes, and to GitHub is refused; an archive uploaded to a write host is refused, and let through with `network.unreadable: allow`;
- on a host of `network.write`, `git clone` works, while another POST there, or a fetch with a `PRIVATE-TOKEN` header, is refused or sent without that header; a GET elsewhere whose headers go over the total cap, or hold a forbidden value, is refused, while one with a vendor header under the cap works; a remote MCP server on an `any: true` entry works from Claude Code, one on MCP's current revision and one on an older revision with sessions (opened, used, closed with DELETE), while a header MCP does not name is still dropped there;
- as root, a direct connection out, a DNS query to an outside server, my machine's other ports, my local network and another sandbox, over IPv4 and IPv6, all fail, and again after a reboot of my machine; with `network.mode: open`, the same still fail, while through the proxy a POST to any host and SSH to a public server work, and my machine, my local network and another sandbox, named or resolved, are refused; another sandbox cannot use this sandbox's proxy;
- after `stop` and `start`, and after a reboot of my machine and `start`, the proxy is back; after I switch back to my own session, the sandbox still reaches GitHub through it;
- for the CLI's account, `accesschk` finds none of my data readable, apart from the shared folders it is meant to read (configs, inbox, hand-over), and no folder on my `PATH` or of a program that starts on its own writable, and a try as that account confirms it; LLMNR, NetBIOS, mDNS and WPAD auto-detection are off on my machine;
- after `destroy`, the proxy's log is among the collected files, and no header or body is in it;
- the refusals above also run as automated tests in CI, so a change that weakens one fails there.

**Effort**: 3 d (3.5 d with Multipass; 0.25 d more before D15 dropped the measured header list)

### M4 GitHub identity and agents' logins

**Merged on 2026-12-25** (pull request 14): the rules of GitHub's writes in fork mode, tested against a fake GitHub. Left: the token (F3), the Claude login and what `destroy` and `rebuild --purge` do on GitHub.

**Tasks**
- [ ] GitHub as F3 settled: one token per sandbox, made in my own session and handed over at `create` through the hand-over folder ([Isolation](#isolation)) into the keychain, its expiry read from GitHub's answers (the `github-authentication-token-expiration` header); revoked at `destroy` (a manual step `destroy` waits on, until the token returns 401), replaced the same way near its expiry, which `start` warns about a week ahead; `gh` installed with it, absent when the config has no GitHub identity; every other login GitHub accepts (cookies, a token in the URL) stripped.
- [ ] The allow-list of GitHub's writes on the REST API and for `git` ([The proxy](#the-proxy)), measured from what `gh` and `git` need in fork mode (D15): branches only under `bot/<name>-<id>/`, read from the commands `git` sends before its pack; on the upstreams, comments only on the bot's own pull requests, their author looked up; GraphQL refused until M5; the refusals of the done criteria below as automated tests against a fake GitHub, run in CI.
- [ ] `github.repos` on the REST API and for `git`: a request tied to a listed repo gets the token, and so does one that tells nothing about other repos (`/user`, `/rate_limit`) or a read of an unlisted public repo's releases and tags; any other leaves without it; the upstreams and the bot's forks counted in. At `create` and each `start`, the bot's repos and memberships read through the API: refused while it can see a private repo or has a role on any repo but its own forks (D15).
- [ ] `rebuild --purge` ([Lifecycle](#lifecycle)): the sandbox's branches listed, then deleted, and their pull requests closed.
- [ ] Fork mode: `github.upstreams`; at `destroy`, the fork checked for added deploy keys, webhooks and collaborators, and for Actions turned on; the fork's sync route as F3 recorded it.
- [ ] The service's own log of the bot's actions: whether a personal account's log can be read through the API; if so, collected at `destroy`, otherwise said in the threat model.
- [ ] The manifest with real resources: a `destroy` killed after the token's revocation and before the certificate authority's deletion, then run again.
- [ ] The Claude login as F2 settled ([ADR 0002](adr/0002-agents.md)): the sign-in guided at `create` (the link opened on the phone or in my own session, the code handed back), the login and remote control's own secrets held by the proxy, placeholders inside; renewed through the proxy; logged out at `destroy`, which checks that it is refused before the proxy's copy goes.
- [ ] The Claude login confined (D14): the agent adapter's list of Anthropic's calls, everything else there refused with 403; an environment or a session only if Anthropic gave it to this sandbox; the login added only to a call that asks for one; the holes F2 found kept as tests. On the agent's telemetry and feature-flag hosts, only its own client key passes.

**Done when**, from a sandbox, on F3's scratch repo:
- pushing a branch under `bot/<name>-<id>/` to its fork and opening a pull request on the upstream through the REST API work, as the bot, and a comment on that pull request goes through; a GraphQL request is refused;
- pushing to or deleting a branch outside `bot/<name>-<id>/` (an earlier `create`'s id included), and editing or deleting a comment or a pull request of mine, are refused;
- the token appears nowhere in the VM (`env`, files, `git credential fill`) nor in the proxy's log; a request to another host leaves without it;
- a push with another token, a cookie or a token in the URL sent from inside reaches GitHub with the sandbox's token instead;
- creating a repo (from a template too), a fork or a gist, transferring the fork, turning on its wiki, an invitation, a comment on a repo that is not an upstream, a comment on an upstream's issue or on a pull request there that is not its own, an issue on an upstream, a pull request to a repo not in `upstreams`, approving or merging a pull request, writing a release, posting a commit status, a `/dispatches` call, approving or re-running a workflow run, and adding a deploy key, a webhook or a collaborator to the fork are refused through REST;
- with `github.repos` and `upstreams` both set, cloning the upstream and pushing to the fork work, and mise's release lookups get GitHub's authenticated rate limit (`x-ratelimit-limit` at 5000), while `create` and `start` refuse once the bot is given a role on a repo other than its forks or can see a private repo (D15);
- `rebuild --purge` lists and deletes the sandbox's branches, and closes their pull requests;
- a Claude login sent from inside reaches Anthropic replaced by the sandbox's;
- no browser under the CLI's account holds a github.com session of the bot or a claude.ai session;
- a `destroy` killed after the token's revocation and run again finishes, with nothing left in the manifest, the keychain or the certificate authority;
- the issue records whether the bot's own actions log can be read; Actions turned on in the fork are caught at `destroy`;
- while the sandboxes use the organization account (D14): Claude Code and remote control work, while a connector's call, `claude --cloud`, `claude --teleport`, the list of my other sessions and a change to the account's skills or plugins fail at the proxy, also with the sandbox's managed settings removed as root, and on a sandbox past Claude Code's first start;
- a call to Claude Code's telemetry or feature-flag hosts carrying another client key is refused;
- after `stop` and `start`, and after a reboot of my machine and `start`, `gh api user` works; `start` warns when the token expires within a week;
- pushing to the upstream's `main`, merging its own pull request and pushing a workflow file are refused, and so is changing a setting of its fork;
- after `destroy`, the GitHub token returns 401 and the agent's login is revoked as F2 described.

**Effort**: 1.75 d (0.5 d more before D15 moved collaborator mode out)

### M5 GitHub's GraphQL and push contents

**Merged on 2026-12-25** (pull request 14), with its automated tests. Left: the checks from a real sandbox, with F3's token.

**Tasks**
- [ ] GraphQL parsed as the MVP needs it ([The proxy](#the-proxy), D15): `createPullRequest` alone in its document and on an upstream, its `repositoryId` among the upstreams' ids fetched at `create`; any other mutation refused with a message naming the REST call to use; queries passed. The full rules (mutations tied to listed repos by the ids they name, edits only on the bot's own, queries tied root field by root field) wait for collaborator mode ([Later](#later)).
- [ ] Fuzz targets for the GraphQL parsing and the pack reading; the refusals of the done criteria below as automated tests, run in CI.
- [ ] The forbidden-values check on `git push`: the pack unpacked (files, commit messages, branch names), including the parts git sends as changes against what GitHub already holds, or a full pack asked for (git's `no-thin` capability).

**Done when**, from a sandbox, on F3's scratch repo:
- `gh pr create`, `gh pr view`, `gh pr list` and `gh issue list` work on the listed repos;
- through `gh api graphql`, any mutation but `createPullRequest` (`addComment`, `updatePullRequest`, `mergePullRequest`, `createRepository`), a `createPullRequest` on a repo outside `upstreams`, a document holding two operations, and a mutation behind a fragment, a comma or a byte-order mark are refused, each with a message naming the REST call where there is one; `gh pr comment` fails with that message, and the same comment through `gh api` works;
- a push whose file, commit message or branch name holds a forbidden value is refused before it reaches GitHub, thin pack or not;
- a push adding 100 MB of files is checked and goes through, the proxy holding it 5 s at most (its log records how long it held each request).

**Effort**: 1 d (1.75 d before D15 left GraphQL's full rules for later)

### M6 Agents ready at start

**Tasks**
- [ ] A `tmux` session, one window per configured agent: `claude remote-control` for Claude Code, from `~/work`, in `same-dir` mode, prompts off by default (F2). The CLI starts it through the runtime's command execution once the setup is copied and the self-test passes, never at boot; a script in the window starts the agent again when it exits, waiting between tries and never giving up (a Docker Sandboxes VM has no systemd).
- [ ] `attach` (M2) lands in that session.
- [ ] The agents' setup ([Agents' setup](#agents-setup)): each agent's folder and the shared instructions copied in at `create` and at each `start`, before the agents start, under the block generated from the config; a folder holding a login file refused.
- [ ] The self-test of [Lifecycle](#lifecycle) at `create` and at each `start`, before the agents start: from outside through the runtime's commands (mounts, SSH agent forwarding, shared stores) and the OS's (the restricted network's rule, or the sandbox's network policy with Docker Sandboxes, present and unchanged), through the proxy to its reserved name with a value the proxy must have seen from this sandbox, from inside a direct connection to a public address and to my machine failing, and the settings in force read inside (`/status`).

**Done when**: after `create`, and again after `stop` and `start`, the sandbox appears in the Claude app and takes a task without opening a terminal; in a session started from the app, no connector in `/mcp`, messages from other sessions refused, peer machines isolated, `SendMessage` and `ListAgents` denied, no skill or plugin from the account, and `/status` shows the managed settings as the source in force or, on the organization account, messages still refused through the local settings; `attach` shows the same session; after the proxy is stopped for more than 10 minutes and started again, the sandbox appears in the app again; after a reboot from inside the VM, the agents stay stopped until `start`; a skill and the shared instructions from my folders are there in a session started from the app; a skill changed in my folder is there after `stop` and `start`, with the sandbox's history and memory still there; a folder holding `.credentials.json` is refused at `create`; a self-test that fails keeps the agents stopped and says why, for an SSH agent forwarded on purpose (seen from outside) and for a proxy setting changed so the test's value never reaches the proxy, and for the restricted network's rule removed from an admin account.

**Effort**: 1.5 d

### M7 Acceptance

**Tasks**
- [ ] On F3's scratch repo: a `.mise.toml` pinning a few tools, a test that starts a k3d cluster, and an apply workflow in an environment that needs my approval, as [Work process](#work-process) says.
- [ ] From a sandbox on the restricted network, the agent clones this project's repo through the bot's fork, sets up its tools from the repo's own docs (`.mise.toml`, `task setup`), runs its tests and opens a pull request from the fork as the bot, from a branch under `bot/<name>-<id>/`; on the scratch repo, from its fork too, it runs the k3d test.
- [ ] This project's agent instructions (`CLAUDE.md` or `AGENTS.md`): a tool an agent needs goes into `.mise.toml`, in the pull request ([Tools](#tools)); agents act only on issues and comments I wrote and nobody else edited; work starts from the upstream's `main`; identifiers stay out, placeholders instead, as `docs/publishing-checklist.md` says ([Repo and publication](#repo-and-publication)).
- [ ] The install step: F5's install script, run from my admin account, downloads a release's binary, checks its attestation and installs that file into a folder the CLI's account cannot write; the CLI's account moved to that release. From then on, this project is developed in its own sandboxes, and only those binaries of it run on my machine (D13).

**Done when**, from the sandbox:
- this project's tests and the scratch repo's k3d test pass; the bot's pull request on this project waits for my approval, its workflows too; once I have reviewed it, a push to its branch makes my `gh pr merge --match-head-commit` with the reviewed commit fail;
- this project's agent instructions hold the rules of the tasks above;
- the password manager, the GPG key, the kubeconfig, my SSH keys and my Windows files cannot be reached, and my personal `gh` login, OVH and Cloudflare credentials are absent; a scan of my machine and my local network from the VM finds only the proxy's port;
- as the bot, pushing to this project's repo, approving in a way that counts, merging, and creating a `v*` tag or a release are refused;
- on the scratch repo, a `/dispatches` call from the sandbox is refused (at the proxy, and by GitHub since the bot has no role there), the apply workflow I start waits for my approval, and a pull request workflow from the fork sees no write credential;
- the next pull request on this project is opened by the bot from a sandbox;
- on my machine, the install step refuses a binary with no attestation, or one built by another workflow, and the CLI's account cannot overwrite the installed binary.

**Effort**: 1.25 d

### M8 Documentation

**Tasks**
- [ ] README: the problem, a one-command example, the host requirements with F1's numbers ([Size and host](#size-and-host)), the threat-to-control table, what is not covered.
- [ ] `CONTRIBUTING.md`: how to write a runtime, agent, identity or secret-store adapter, from the contracts of [Adapters](#adapters); one good first issue per missing adapter.
- [ ] `THREAT_MODEL.md` updated with what M1 to M7 measured.

**Done when**: on a clean account, `create`, `attach` and `destroy` run from the README alone, with the log attached to the issue once its identifiers are replaced by placeholders; a good first issue exists for each missing adapter; `THREAT_MODEL.md` records each measure of M1 to M7 next to the item it covers.

**Effort**: 0.5 d

## Stage 3: infrastructure identities, read-only

Decided on 2026-12-18: agents get read access to OVH, Cloudflare and, once one exists, a Kubernetes cluster of mine, enough to read and run `terraform plan`. Every change (`apply`, Ansible, `kubectl` writes) stays on my machine or goes through pull requests. All three are added by the proxy (D9).

### I1 Cloudflare identity

**Tasks**
- [ ] Bitwarden adapter as D11 says (moved from the MVP on 2026-12-19: the MVP has nothing to fetch): `bw` on its own data folder, unlocked at `create`, `destroy`, and `start` when a renewal needs it, an item fetched when needed, never written on my machine, the session key only in the CLI's process.
- [ ] A token creator in the sandbox Bitwarden account: a Cloudflare token allowed only to create and delete tokens, itself limited to my public IP and with an expiry, never used inside a sandbox. Kept up by hand: when my public IP changes, I update its IP filter in Cloudflare's dashboard before the next `start`, which would otherwise be refused; when it expires, I make a new one.
- [ ] At `create`: a token per sandbox, named after it, read permissions on the chosen zone (DNS, Access) and Tunnel read (account-wide), **limited to my public IP**, **expiring** after the sandbox's `lifetime`; held by the proxy, a placeholder in `CLOUDFLARE_API_TOKEN`. At `start`: replaced (a new one made and handed to the proxy, then the old one deleted), expiring at now plus the `lifetime`. At `destroy`: deleted.
- [ ] `terraform plan` of a small Cloudflare configuration in F3's scratch repo, from a sandbox: what it needs, and whether the Terraform state it reads holds secrets (if so, the state stays out of the sandbox and `plan` stays on my machine); the state's backend named, and its read-only credential added as an identity of its own (an adapter and the config's `state` entry), held by the proxy, with a signature on each request if the backend is S3 storage; `plan -lock=false`.
- [ ] Cloudflare's audit log of the token's actions: whether it can be read through the API with a read permission; if so, collected at `destroy`.
- [ ] A changed public IP: once I have updated the creator's filter, `start` replaces the token with one limited to the new IP, and the proxy refuses the new IP as one of my side's ([The proxy](#the-proxy)).

**Done when**: from a sandbox, reading the zone's DNS records works; creating or deleting a record returns 403; the same token used from another IP is refused; after my public IP changes, the creator's filter updated by hand and a `start`, reading works again and the new IP is refused through the proxy; after a `start`, the token's expiry is now plus the `lifetime` and the previous token is deleted; the issue records whether `plan` can run in a sandbox, and writing the state with the sandbox's backend credential fails; after `destroy`, the token returns an error, a `destroy` killed after the token's deletion and run again finishes, no Bitwarden session key is left in my environment or on disk, and the CLI's `bw` knows only the CLI's Bitwarden account.

**Effort**: 1.75 d

### I2 OVH identity

**Tasks**
- [ ] OVH credentials on my machine allowed to create and delete service accounts and IAM policies (in the sandbox Bitwarden account), never used inside a sandbox; if no policy can confine them to that, the per-sandbox identities are made by hand. Able to write IAM policies, they count as admin ([Identities](#identities)).
- [ ] At `create`: a service account per sandbox (OAuth2 client credentials) and an IAM policy listing one by one the read actions allowed on the VPS and the domains: not the snapshot download nor the domain's transfer code; no reinstall, reboot, rescue mode, console, orders or billing. At `destroy`: both deleted.
- [ ] Check: the IAM actions available for the VPS and domains, and the Terraform provider's support for service accounts and for placeholders while the proxy adds the token; the Terraform state, as in I1.
- [ ] Through the proxy: it holds the client credentials, renews the tokens and adds them on OVH's API; OVH's official CLI installed with the identity if it supports service accounts.
- [ ] OVH's log of the service account's actions: whether it can be read through the API; if so, collected at `destroy`.

**Done when**: from a sandbox, reading the VPS and the domains works; rebooting the VPS, editing a DNS record, any order, the snapshot download and the transfer code are refused; the issue records whether `plan` can run in a sandbox; after `destroy`, the credentials no longer work.

**Effort**: 1 d

### I3 Kubernetes identity (once a cluster exists)

Comes once a cluster of mine exists; tracked here so the design is ready.

**Tasks**
- [ ] A minter in the sandbox Bitwarden account, instead of my admin kubeconfig: it can only create service accounts and their tokens in a dedicated namespace, and cluster-wide bindings to the `view` role alone; a ValidatingAdmissionPolicy lets its bindings name only service accounts of that namespace; the read rules that custom resources add to `view` listed.
- [ ] At `create`: a service account per sandbox, bound to `view` cluster-wide (resources and pod logs, **no Secrets**), a token expiring after the `lifetime` (within the cluster's maximum), renewed at each `start`.
- [ ] Where the API sits behind Cloudflare Access: an Access service token per sandbox, made by the Access service-token creator in the sandbox Bitwarden account, allowed only on the API's hostname, deleted at `destroy`.
- [ ] The proxy adds the token, and the Access token if any; `kubectl` installed with a kubeconfig holding placeholders.
- [ ] At `destroy`: the service account, and the Access token if any, deleted.

**Done when**: from a sandbox with no repo cloned, `kubectl get pods -A` and `kubectl logs` work; `kubectl get secrets`, any create, edit or delete, and `exec` are refused; the minter cannot read Secrets nor bind another role, and binding `view` to `system:unauthenticated` is refused; after `destroy`, its credentials are refused.

**Effort**: 0.75 d

## Later

- **Cloud VM runtime** from the same cloud-init (for example a free tier such as Oracle Cloud Always Free, to check), for machines too modest for a local VM.
- **Remote terminal** from another computer: Tailscale or Cloudflare Tunnel (free), never an open port.
- **Other agents**: **Codex** first (postponed on 2026-12-18), a second adapter in `internal/agent/`, chosen with `agents: [codex]` or next to Claude Code (`[claude-code, codex]`, one `tmux` window each):
  - **login**: a ChatGPT subscription by device code (an OpenAI API key also works, billed by use: flagged before any use); inside the VM unless the runtime or the proxy keeps it outside; logged out at `destroy`, its revocation to check;
  - **phone access**: set up only from its macOS desktop app today; until it works from a Linux host, Codex is used through `attach` from my machine;
  - **repo instructions**: Codex reads `AGENTS.md`, Claude Code `CLAUDE.md`; the rules (a tool goes into `.mise.toml`, in the pull request) must reach both, for example a `CLAUDE.md` that points to `AGENTS.md`;
  - **network**: OpenAI's hosts in the restricted network's write list, its login replaced at the proxy if it can be;
  - **its setup** ([Agents' setup](#agents-setup)): `agents.codex.config` copied into `~/.codex` (`config.toml`: approval and sandbox modes, MCP servers; its skills if it has them), its `auth.json` refused; the shared instructions in `~/.codex/AGENTS.md`; whether it has settings that override the user's, as Claude Code's managed settings do, to check.

  Then Gemini…
- **Collaborator mode and the full GitHub rules** (out of the MVP on 2026-12-21, D15; about 2 d, an issue of its own, F3's and M4 to M5's share of the cut): the bot as a collaborator (Write) on repos, private ones included, with the rules [The proxy](#the-proxy) marks "after the MVP": issues and comments on those repos, edits and deletions only on what the bot wrote (by the proxy's lookup of its author, on REST and GraphQL), GraphQL mutations on the allow-list tied to listed repos by the ids they name, queries tied root field by root field. `create` and `start` then accept the repos where the bot is a collaborator. Moved from F3:
  - a public scratch repo, the **collaborator** one, where the bot is invited (fixed Write-like access on a personal account's repo, no settings, rulesets or collaborators), next to F3's upstream one;
  - rulesets on its `main`: pull request with **one approval required** and **code-owner review** (a `CODEOWNERS` file with `* @me`), stale approvals dismissed when commits are pushed, approval of the most recent push required, required checks pinned to GitHub Actions as their source, me (repo admin) in the bypass list, so the bot's approval counts for nothing and it cannot merge without my approval (after it, merges are refused at the proxy) while mine still merge; force push and deletion blocked in a second ruleset with no bypass; on `v*` tags, creation, update and deletion by me only;
  - a **fine-grained token**: whether it reaches a repo owned by another user where the bot is a collaborator (as far as I know, it does not);
  - **private repos get no rulesets on GitHub Free**: on a private repo, a collaborator bot can push and force-push to `main`. Options: the repo owned by a free organization where the bot is a **Read** member working from its own fork (enforced by permissions, not rules); a check that `main` only holds my signed merges (detects, does not prevent, and a force push can rewrite it); the bot on public repos only. Decided with me before the bot works on a private repo;
  - **a GitHub App**, for comparison, for those repos (D10): permissions without Administration or workflows, installed on chosen repos only, its key on my machine and the hourly tokens renewed by the proxy, commits as `app[bot]`; built only if it clearly wins over the classic token (no manual step, tokens limited to those repos), as an issue of its own of about 1 d. A token made per sandbox for its repos and a few permissions would have GitHub itself enforce the repo list and several refused writes ([What already exists](#what-already-exists));
  - its checks: pushing to `main`, merging its own pull request without my approval, merging after a push that follows my approval, and moving or deleting a `v*` tag are refused; on a pull request I opened, the bot's approval leaves the code-owner review missing, and a commit status it posts does not satisfy a required check; changing the ruleset returns 403; through `gh api graphql`, `addComment` on a repo that is neither one it is a collaborator of nor an upstream, `updateIssueComment` and `updatePullRequest` on a comment or a pull request of mine, a query on another of the bot's private repos (by its name or by a node id), `search` and `viewer`'s repo list are refused.
- **A header allow-list on reads**, measured from the tools of M3's done criteria (`apt`, `npm`, `pip`, Go, `docker`, mise, `git`), if the cap of D15 proves too loose.
- **More encodings for the forbidden-values check**: hex and reversed text (moved out of M3 on 2026-12-19).
- **Other identities**: GCP (a dedicated service account, removed from the MVP's follow-up on 2026-12-18), Hetzner Cloud, Vault.
- **Other secret stores**: free ones such as KeePassXC or `pass`, as adapters ([Adapters](#adapters)).
- **Write access on another identity** (only GitHub writes for now, decided on 2026-12-19), under the rules of [Write identities](#write-identities). The smallest unit each service allows: a Kubernetes namespace that the cluster's own deployment does not manage (its Secrets readable); a Cloudflare zone kept for tests, never my main domain's DNS (a token covers a whole zone); OVH actions on one resource, never reinstall, rescue mode, console, nameservers, orders or billing.
- **Used at a company** (D12, postponed on 2026-12-19: personal use only for now; noted on 2026-12-19): a separate install on the company's machine, after its security team's review (the public threat model and ADRs help) and its OK on VMs and on a proxy that decrypts HTTPS; the runtime's licence checked for company use (Docker Desktop needs a paid subscription above 250 employees or $10M revenue, whether Docker Sandboxes does too is to check; Multipass is free). Already decided:
  - **its own tools and accounts only**: its Claude seat with remote control turned on by an admin, a machine account or a GitHub App in its organization, its secrets manager; its terms, data processing agreement and retention apply;
  - **one install and its own sandboxes per company**, never two in one, with none of my identities, and never a token of theirs in my machine's CLI account; configs and the forbidden-values list in its private repo;
  - **my bot never joins its organization**: my own sandboxes' token would then reach its repos;
  - **restricted network**, whether the agent reads the web decided with it.

  Not covered by the MVP: other forges (GitLab, Azure DevOps, GitHub Enterprise Server), working behind the company's own proxy that decrypts HTTPS, macOS as the host, Claude through Bedrock or Vertex (no remote control).
- **Launch from GitHub Actions** onto a cloud VM, if it becomes useful. The earlier Kubernetes runtime (gVisor pods, a controller pulling requests) is dropped: full control needs a VM.

## Open points

- OVH (I2): whether its Terraform provider accepts placeholders while the proxy adds the token. Answered on 2026-12-24 from OVH's docs and API description: a policy can name a service account and allow read actions one by one (35 on the VPS, 36 on domains and zones), so the snapshot download (`vps:apiovh:snapshot/download/get`) and the transfer code (`domain:apiovh:authInfo/get`) can be left out; the provider takes a service account's id and secret, or a token, and tokens last about an hour.
- Whether `terraform plan` can run in a sandbox without a state that holds secrets (I1, I2).
- Docker Sandboxes: whether a new version of `sbx` fixes what F1 works around (`/dev/kmsg` for k3d, the link in the temporary folder, [ADR 0001](adr/0001-runtime.md)). On 2026-12-24, 0.57.0 is still the latest and both issues are open.
- The runtime on macOS and Linux: untested by me; CI or contributors.
- Tools that pin certificates or refuse a placeholder credential (M1, I1 to I3).
- Per-sandbox GitHub token: creation and revocation (F3).
- Fork mode: the token scope it needs, and `git` and `gh` with a fork and its upstream through the proxy (F3, M4); syncing the fork once the upstream changes a workflow (F3).
- The GitHub writes `gh` and `git` need in fork mode, for the allow-list (M4), what `gh pr create` sends besides `createPullRequest`, and how the proxy reads a `git push`'s pack for the forbidden values (M5).
- Protecting `main` of a private repo from the bot without rulesets (GitHub Free): organization with a Read bot and forks, a detective check, or publishing earlier (with collaborator mode, [Later](#later)).
- Whether a personal Claude account can turn cloud sessions off (a question for Anthropic's support, F2); the proxy refuses them either way.
- Whether a personal GitHub account's log of the bot's own actions can be read through the API (M4): on 2026-12-24, GitHub's docs only describe its page on the website, so the proxy's log is the record unless M4 finds otherwise.
- Possible link with OWASP's Agent Control Standard (ACS, its coding agents group).
