# Security policy

keyless-agent-vm is a personal project at an early stage: there is no release yet, so no version is supported.

## Reporting a vulnerability

Please report it privately through GitHub's private vulnerability reporting: the **Security** tab of this repo, then **Report a vulnerability**. Do not open a public issue or pull request for it.

The project has a single maintainer, so no response time is promised. A report is read, and if it is confirmed, fixed as soon as I can and disclosed through a GitHub security advisory, crediting you unless you ask otherwise.

## Scope

The code in this repo, its release workflow and its published binaries; until there is code, the design in [docs/plan.md](docs/plan.md). An identifier or a secret published here by mistake counts too: please report it the same way. A flaw in a tool this project builds on (Docker Sandboxes, Multipass, Claude Code, GitHub) goes to that tool's maintainers. The design's known limits, listed in the plan's [threat model outline](docs/plan.md#threat-model-outline) under "Not covered", are not vulnerabilities in themselves; a way around a control the plan says is covered is.
