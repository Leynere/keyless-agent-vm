# keyless-agent-vm

VMs where AI coding agents have full control (root, Docker, any tool they install) while holding no key: every identity's login stays in a proxy outside the VM, which adds it only to requests for its own service (the agent's own login too).

**Status: early stage, nothing to use yet.** The CLI makes, starts and destroys a sandbox with Claude Code in it, and has no release. The design and the work are in [docs/plan.md](docs/plan.md); its stages are the milestones and its entries the issues.

**Built for my own use, shared as is.** No support is promised, and issues or pull requests from others may go unanswered.

## What it aims at

- **A sandbox VM not tied to a project**: long-lived, rebuilt in one command, several side by side. Built for Windows (Home included); macOS and Linux are meant to work but untested.
- **On an existing VM runtime**: Docker Sandboxes, chosen after a trial ([ADR 0001](docs/adr/0001-runtime.md)); Multipass stays the fallback.
- **Agents ready at start**: Claude Code running under remote control, driven from claude.ai or the phone.
- **Identities of its own, none inside the VM**: a GitHub bot account working from its own fork, with a token per sandbox, and read-only Cloudflare, OVH and Kubernetes access; each credential is created for the sandbox, revoked when it is destroyed, and held and added by the proxy.
- **A restricted network by default**: reads (GET and HEAD) anywhere, other methods only to the hosts of the sandbox's identities, the agents' providers and hosts listed per sandbox, every write checked against a list of values that must never leave, except what goes to the agents' providers.

It will need a paid Claude plan, since remote control requires one, and a free Docker account; the host requirements are in the plan's [Size and host](docs/plan.md#size-and-host).

Why not an existing tool: none found combines a VM on any OS, agents already under remote control, and identities created and revoked with the sandbox; the survey is in the plan's [What already exists](docs/plan.md#what-already-exists).

What it protects, what is built so far, and what it does not cover are in [THREAT_MODEL.md](THREAT_MODEL.md).

## Working on it

With [mise](https://mise.jdx.dev) active in your shell: `mise install`, `task setup`, then `task lint` and `task test`. Agents follow [AGENTS.md](AGENTS.md). A sandbox config is described by its [schema](schema/sandbox.schema.json) and an [example](examples/dev.yaml), and checked with `keyless-agent-vm check <file>`.

## Security

See [SECURITY.md](SECURITY.md).

## Licence

[Apache-2.0](LICENSE).
