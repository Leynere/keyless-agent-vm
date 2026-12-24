// Package agent installs and starts the coding agents, through one adapter per agent: Claude Code (M1, M4, M6). An
// adapter knows how the agent logs in, which calls its own work needs, and where its setup and transcripts are. The
// contract is in docs/plan.md, "Adapters".
package agent
