# Threat model

What a sandbox protects, against what, and what it does not. It is written before the code: most controls are still to be built, and the **State** column says which.

- **Seen in F1**: tried on Docker Sandboxes, with a test proxy, on 2026-12-22 and 2026-12-23 ([ADR 0001](docs/adr/0001-runtime.md)).
- **Seen in F2**: the same, with Claude Code's login confined, from 2026-12-23 to 2026-12-26 ([ADR 0002](docs/adr/0002-agents.md)).
- **Seen in F3**: the same, with the bot's GitHub token, on 2026-12-26 ([ADR 0003](docs/adr/0003-github-identity.md)).
- **In place**: a setting, an account or a check that already works, on GitHub or on my machine.
- **M1 to M9, F4, F5, I1 to I3**: comes with that entry of the [plan](docs/plan.md).

The reasons behind each control are in the plan's [Design](docs/plan.md#design). This page is updated when a control is built, measured or found wanting.

## The setting

An AI coding agent is root in a VM. It reads web pages, issues and repos, so **I assume it can be taken over at any time** by a prompt injection, and that everything inside the VM then works for the attacker. The controls that count are therefore outside the VM; those inside only help an agent that behaves.

**Trust boundaries**, from the least trusted:

1. **The VM**: nothing in it is trusted, its files, its logs and its own reports included.
2. **The proxy and the CLI**, on my machine, under a standard account of their own that holds none of my keys. They read hostile traffic and hold the sandbox's identities.
3. **My own account**, where I review, merge and keep my keys. It treats what comes from 1 and 2 as hostile files.
4. **GitHub**: the repo's rules, my review, and the release workflow behind my approval.

**Attackers considered**: whoever writes something the agent reads; whoever gets a pull request in front of me; whoever takes a copy of a credential; a compromised dependency. **Not considered**: someone with access to my unlocked machine, or a breach of GitHub, Anthropic, Docker or Cloudflare themselves.

## What is protected

| # | Asset | Why it matters |
|---|---|---|
| A1 | My machine's files and keys: password manager, GPG, SSH, kubeconfig | They open everything else |
| A2 | My personal accounts: GitHub (owner), OVH, Cloudflare | Same |
| A3 | The credentials that make the identities: Cloudflare's token and service-token creators, OVH's, the Kubernetes minter | Some are close to admin, so they count as the accounts themselves |
| A4 | The bot account: password, recovery codes, authenticator app | Whoever holds it is the bot, beyond any `destroy` |
| A5 | My Claude login and claude.ai account: every sandbox's sessions and mine, cloud sessions, connectors, its GitHub connection | Not limited to a project |
| A6 | My own Claude Code sessions on my machine | They run as me |
| A7 | The sandbox identities' tokens and keys | They act within their scope from anywhere |
| A8 | The forbidden-values list, readable by the CLI's account | It lists what must never be public |
| A9 | The transcripts | Everything the agents saw |
| A10 | The Docker account made for `sbx` | It could be used from inside if `sbx` ever added its login |
| A11 | The repos' `main` | Everything merged is applied |
| A12 | This project's releases | They run on my machine, under the CLI's account |
| A13 | The production infrastructure: VPS, DNS, cluster | What it all runs |

## Covered

### The VM and my machine

| # | Threat | Control | State |
|---|---|---|---|
| C1 | My files and keys read from the VM | A separate VM, no mount of a folder of mine, no key or login copied in | Seen in F1; checked at each start: M6 |
| C2 | My machine, my local network or another sandbox reached, directly or through the proxy | The runtime's rules leave the VM one port, its own of the proxy, in open mode too. The proxy refuses my side's addresses, named or resolved, my public IPv4 and IPv6 prefixes included. LLMNR, NetBIOS, mDNS and WPAD off on my machine | Runtime's rules seen in F1; proxy: M3 |
| C3 | Something of my machine shared by the runtime: SSH agent, skills store | Turned off, and read again from outside the VM at each `create` and `start`, and before each terminal or `cp`; the runtime's version pinned | Seen in F1; self-test: M6 |
| C4 | My machine written, or agent code run on it, through `cp` | The CLI reads a stream itself and writes only what passes: no link, no path outside, no `.git` entry or bare repository, no file Windows acts on when its folder opens; names normalized first | M2 |
| C5 | Agent-written code reaching my keys, my password manager or the bot account | The CLI runs under its own account, in its own session, from attested binaries that account cannot replace. The repo's hooks, tasks and tools never run under mine. The bot never signs in there. What lands in the quarantine is read with my own script | Account in place; M2, F5, M7 |
| C6 | The collected transcripts read by someone else | Encrypted with `age` to my public key when collected | M2 |
| C7 | An agent widening its own rights | The config, the agents' setup and the identity-making credentials stay outside the VM and out of any repo the bot reaches | M2, I1 |

### The identities

| # | Threat | Control | State |
|---|---|---|---|
| C8 | An identity copied out and used elsewhere, or after `destroy` | None enters the VM: the proxy adds it. Neither does the code of Claude's sign-in, whose link is made outside. Revoked at `destroy` | Claude login, remote control's secrets and the logout seen in F2; M3, M4 |
| C9 | The proxy sending a credential to another host, or serving another sandbox | The destination is fixed when the connection opens; the TLS name, each request's host and the server's certificate must match; one port and one password per sandbox | One port each seen in F1; M3 |
| C10 | An attacker's account reached with a login they hand to the agent | Every login sent from inside is removed on the identities' hosts and the agents' providers. The sign-in to Claude passes with the code that I just gave, and no other. On hosts of `network.write`, only `git`'s fetch passes. Elsewhere, reads only | M3, M4 |
| C11 | My accounts, or an organization's data, used through the Claude login | The proxy adds it only to Claude Code's own calls and remote control's, and refuses connectors, cloud sessions and my other sessions. No repo or data of that organization enters a sandbox | Seen in F2; M4 |
| C12 | An agent taken over in one sandbox instructing another, or a session of mine | Every sandbox and my own sessions refuse messages from other sessions; the tools are denied, and the proxy refuses the calls | The proxy's refusal seen in F2, the one on the receiving side not shown; M4, M6 |
| C13 | A credential left behind by a `destroy` that failed | A manifest written before each resource is made; `destroy` runs again from it | M2, M4 |
| C14 | A sandbox, or the CLI's account, in doubt | `rebuild` with new identities; for the account, a recovery of its own: account made again, credentials rotated, the bot's tokens revoked | M2; recovery: [Isolation](docs/plan.md#isolation) |

### GitHub

| # | Threat | Control | State |
|---|---|---|---|
| C15 | A push to `main`, or a change to the rules or settings | The bot has no role on the repos it works on in the MVP (D15) | In place here; GitHub's refusal seen in F3, for `main` and the settings |
| C16 | Another branch pushed to, moved or deleted | Pushes only under `bot/<name>-<id>/`, read by the proxy in what `git` sends | M4 |
| C17 | My comments or descriptions edited, so that an agent obeys text I did not write | No role, so GitHub refuses it. Agents follow only what I wrote and nobody else edited | In place here ([AGENTS.md](AGENTS.md)); GitHub's refusal seen in F3 |
| C18 | The bot approving or merging, or pushing after my approval | No role; my review required, dismissed by a push; merges and approvals refused by the proxy; my merge pinned to the commit I read | Rules in place; M4, M7 |
| C19 | A tag or a release made or changed, a binary swapped | Tags mine only, releases immutable, the release job behind my approval, binaries attested and checked before they are installed | Tags and immutability in place; F5 |
| C20 | A dependency, a build tool or a check changed so that the attested binary does harm, or a leak passes | A pull request that touches them fails until I add a label on its last commit. The release job pins its own Go and never runs the repo's tasks or tools. `govulncheck`, few dependencies | Label check with F4; F5 |
| C21 | A rule of the proxy or of `cp` quietly weakened | Each refusal is a test that runs on every pull request, the code that reads hostile input is fuzzed, and I review | With each entry |
| C22 | A required check faked | Checks pinned to GitHub Actions as their source; commit statuses refused by the proxy | Once F4's checks are required; M4 |
| C23 | A repo's secrets read by a pushed workflow | No `workflow` scope; secrets only in environments that need my approval | No secret here; the refused push seen in F3 |
| C24 | The bot's account used beyond its work: repos, forks, gists, invitations, settings of its fork, comments elsewhere | Only the writes on the proxy's list pass; in GraphQL, `createPullRequest` alone, on an upstream | M4, M5 |
| C25 | On a repo in fork mode, the bot starting a workflow | Its pull requests' workflows wait for my approval; no workflow here is started by a comment or a review | In place here |
| C26 | An injection kept in a branch, coming back in another sandbox | Each sandbox pushes only to its own branches, `rebuild --purge` deletes them, and agents never continue another's | M4 |

### The infrastructure

| # | Threat | Control | State |
|---|---|---|---|
| C27 | A change to the VPS, DNS, tunnels or cluster | Identities that only read. `apply` runs from `main`, behind my approval | I1 to I3; each repo's own side |
| C28 | The bot starting the apply workflow | `/dispatches` refused by the proxy; the workflow waits for my approval and runs only from `main` | M4, M7 |
| C29 | Write credentials read by agent-written code in a pull request's workflow | They live only in the protected environment; pull requests get read-only ones | M7 |

### What leaves, what comes back

| # | Threat | Control | State |
|---|---|---|---|
| C30 | My infrastructure's identifiers published by mistake | Every write and every URL checked against the forbidden values, a value exempt only toward the service it identifies, GitHub never. In my clones, my own hook; here, a check on IP addresses | Hook and address check in place; M3, M5 |
| C31 | The forbidden-values list rebuilt by testing guesses | The first hit stops the sandbox's traffic until I look; the agent never learns which value | M3 |
| C32 | A read turned into a two-way channel: WebSocket, HTTP/2 upgrade, a body | Refused off the write list; the proxy rebuilds each request | M3 |
| C33 | An injection kept across `rebuild` through the agents' setup | Its folders are outside the sandbox; what comes back enters them only as a diff I have read | M6 |

## Not covered

Said plainly, so that nobody counts on it.

**Within what the sandbox may do**

| # | What remains |
|---|---|
| N1 | Everything the identities allow while the sandbox lives, through the proxy, on its own repos |
| N2 | What reading reveals: the infrastructure's layout. Never Kubernetes Secrets, an SSH key or a disk snapshot, but ConfigMaps, pod variables and logs can hold a secret |
| N3 | What the bot pushes to a public repo or to its fork is public at once, before any review |
| N4 | Data let out through a write identity, wherever what it writes can be read from outside or runs code with open internet |
| N5 | A branch the bot pushed can be read by any sandbox that lists that repo, until it is purged |
| N6 | A private repo's `main` on GitHub Free, which has no rules there: the CLI refuses private repos today. M9 adds those of an organization where the bot can only read, from a fork (D16) |
| N7 | Without the `workflow` scope, local actions and the scripts that workflows call can still be changed. So no secret is within reach of a pull request, and where the bot is a collaborator, its runs are a way out |

**Ways out of the restricted network**

| # | What remains |
|---|---|
| N8 | Data leaked on purpose, encoded so that the check misses it: slowly through reads, or through any write; freely with `network.mode: open`. The log shows hosts and lengths, not the data |
| N9 | An API that acts on a GET, with an attacker's login in the URL or a header |
| N10 | A `network.write` host marked `any: true` |
| N11 | Uploads the proxy cannot read, where the config lets them through (`network.unreadable: allow`). Without it, still a binary file under 4 KB sent in base64, unless it is a common archive: keys, signatures and icons look the same. Also a larger one cut in lines unlike those of PEM and MIME: a list of names looks the same. In a `git push`, also a value cut between a folder's name and the names in it |
| N12 | What the agents send to their providers: the conversation, so what they read, unchecked |
| N13 | Claude Code's telemetry and error reporting, left on because remote control needs them: the proxy passes only the feature flags, to Anthropic's own host, and refuses the uploads (F2) |
| N14 | What Claude runs on Anthropic's servers, such as web search, and the images and documents that a question gives by their address: it reaches the internet whatever the sandbox's network (F2). The proxy's log says that it was asked for |

**The Claude account**

| # | What remains |
|---|---|
| N15 | Cloud sessions, my other sessions, and the account's skills and plugins are refused by undocumented paths, which a Claude Code update may change. If they open again, a cloud session is a way out on my subscription, other sessions can be read, and changed skills can run as me where my own sessions share the account |
| N16 | Claude Code runs with its permission prompts off by default (F2): nothing asks before an agent deletes its own work or pushes to its own branches. The limits are the VM, its identities and the proxy |
| N17 | On an organization's account, its admins set Claude Code's policy, hooks included, in every sandbox |
| N18 | A break-in on my claude.ai account: every sandbox's sessions, with only its 2FA in the way where trusted devices are not required |

**My side**

| # | What remains |
|---|---|
| N19 | An escape from the VM through a flaw of the hypervisor: the strongest wall here |
| N20 | A flaw in the proxy: it runs on my machine, reads the sandbox's traffic, and shares the CLI's account with its keychain and the forbidden-values list. What it installs there outlives every `rebuild` |
| N21 | The identity-making credentials, if a flaw in the CLI or the proxy reaches them while they are unlocked |
| N22 | A gap in how the proxy reads GitHub's GraphQL: a mutation taken for a query, or tied to an upstream by mistake |
| N23 | A dependency compromised upstream, beyond what `govulncheck` and few dependencies catch |
| N24 | A new version of `sbx` adding its Docker login to requests from inside: 0.57.0 does not |
| N25 | Hosts reachable only through a VPN of my machine, if one is up: the proxy refuses addresses by type, not by route |
| N26 | Whatever trusts my public IP alone trusts the sandboxes too |
| N27 | What a file copied out does once I open it |
| N28 | A secret I put in an agent's setup folder: readable inside. The CLI only refuses the agents' login files |
| N29 | Transcripts changed by root in the VM before they are collected |
| N32 | A sandbox's proxy password and port, the same for its whole life since the VM is made with them. If the proxy dies while the VM runs, a program of another account of my machine can take the port: the sandbox cannot start meanwhile, and that program reads and answers its plain HTTP, and reads the password. With it, until the sandbox is destroyed, it can use the sandbox's network, its write identities and its agents' logins through the proxy, but not copy them |
| N33 | A sign-in to Claude typed inside the VM, as after `/login`: its link and its code are then the VM's, and enough to sign in elsewhere. I only use the link that `create` or `start` gives, outside |

**People**

| # | What remains |
|---|---|
| N30 | Web pages, issues and repos as a source of prompt injection |
| N31 | Harmful content in a pull request that I approve: everything merged gets applied, so my review is the boundary |
