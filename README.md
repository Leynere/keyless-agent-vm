# keyless-agent-vm

VMs where AI coding agents have full control (root, Docker, any tool they install) while holding no key: every identity's login stays in a proxy outside the VM, which adds it only to requests for its own service (the agent's own login too, where the runtime or the proxy can hold it).

**Status: early stage, nothing to use yet.** The design and the work are in [docs/plan.md](docs/plan.md); its stages are the milestones and its entries the issues.

**Built for my own use, shared as is.** No support is promised, and issues or pull requests from others may go unanswered.

## What it aims at

- **A sandbox VM not tied to a project**: long-lived, rebuilt in one command, several side by side. Built for Windows (Home included); macOS and Linux are meant to work but untested.
- **On an existing VM runtime**: Docker Sandboxes, or Multipass if Docker Sandboxes fails the first trial ([F1](docs/plan.md#f1-decision-runtime-docker-sandboxes-trial-multipass-fallback)).
- **Agents ready at start**: Claude Code running under remote control, driven from claude.ai or the phone.
- **Identities of its own, none inside the VM**: a GitHub bot account working from its own fork, with a token per sandbox, and read-only Cloudflare, OVH and Kubernetes access; each credential is created for the sandbox, revoked when it is destroyed, and held and added by the proxy.
- **A restricted network by default**: reads (GET and HEAD) anywhere, other methods only to the hosts of the sandbox's identities, the agents' providers and hosts listed per sandbox, every write checked against a list of values that must never leave, except what goes to the agents' providers.

It will need a paid Claude plan, since remote control requires one, and with Docker Sandboxes a free Docker account; the host requirements are in the plan's [Size and host](docs/plan.md#size-and-host).

Why not an existing tool: none found combines a VM on any OS, agents already under remote control, and identities created and revoked with the sandbox; the survey is in the plan's [What already exists](docs/plan.md#what-already-exists).

What it does not cover is listed in the plan's [threat model outline](docs/plan.md#threat-model-outline), and will be in `THREAT_MODEL.md`.

## Security

See [SECURITY.md](SECURITY.md).

## Licence

[Apache-2.0](LICENSE).
