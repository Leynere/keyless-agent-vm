// Package proxy is the only way out of a sandbox. It holds every login, adds each one to requests for its own service
// only, applies the restricted network, and checks what leaves against the forbidden values (M3 to M5). The design is in
// docs/plan.md, "The proxy".
package proxy
