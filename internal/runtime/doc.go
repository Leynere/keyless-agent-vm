// Package runtime makes the VMs, through one adapter per runtime: Docker Sandboxes (M2). An adapter creates, starts,
// stops and deletes a VM, runs commands in it, shares nothing of the host with it, and leaves it one way out: its own
// port of the proxy. The contract is in docs/plan.md, "Adapters".
package runtime
