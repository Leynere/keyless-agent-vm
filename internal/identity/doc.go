// Package identity makes and revokes the credentials of a sandbox, through one adapter per service: GitHub (M4), then
// Cloudflare, OVH and Kubernetes, read only (I1 to I3). The proxy holds what an adapter makes; none of it enters the VM.
// The contract is in docs/plan.md, "Adapters".
package identity
