# ADR 0000: the decisions taken before the code

- **Status**: accepted, from 2026-12-18 to 2026-12-26
- **Decides**: D1 to D16, so that issues and pull requests can cite them

The full text, with its reasons and dates, is the plan's [Decisions](../plan.md#decisions) table, which stays the reference. This page is its index. A decision that changes gets an ADR of its own, and its line here points to it.

| # | Decision | Settled by |
|---|---|---|
| D1 | A VM, never a container. Docker Sandboxes is the runtime, Multipass the fallback | [ADR 0001](0001-runtime.md) |
| D2 | Agents sign in by hand at `create`, their login kept outside the VM. Claude Code runs under remote control, started by the CLI after its self-test, never at boot, with permission prompts off by default | [ADR 0002](0002-agents.md) |
| D3 | Go: one binary for Windows, macOS and Linux | |
| D4 | Public from the first commit, for my own use, shared as is | |
| D5 | The name: `keyless-agent-vm` | |
| D6 | OVH and Cloudflare after the MVP, Kubernetes once a cluster exists, all read only | I1 to I3 |
| D7 | A sandbox is not tied to a project, lives long, is rebuilt in one command, and several run side by side | |
| D8 | Restricted network by default: reads anywhere but my side, writes only where an identity or the config allows | [ADR 0001](0001-runtime.md) for the open mode, M3 |
| D9 | No identity inside the VM: this project's proxy holds each one and adds it only for its own service | M3, M4 |
| D10 | A GitHub bot account, working from its own fork | [ADR 0003](0003-github-identity.md) |
| D11 | A Bitwarden account of its own for the credentials that make the identities, and nothing else | I1 |
| D12 | Use at a company: postponed | |
| D13 | The CLI, the proxy and their secrets under a separate standard account of my machine | |
| D14 | An organization account for Claude for now, kept to Claude Code's own work by the proxy; a personal account once that ends | [ADR 0002](0002-agents.md) |
| D15 | In the MVP: fork mode only, no GraphQL write but `createPullRequest`, headers on reads capped rather than listed | |
| D16 | Private repos from a fork too, where an organization gives the bot the Read role, with the hosts it reads listed | M9 |
