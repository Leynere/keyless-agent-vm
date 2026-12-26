package runtime

import (
	"context"
	"io"

	"github.com/Leynere/keyless-agent-vm/internal/config"
)

// State is what a VM is doing.
type State string

// The states of a VM that the core knows. A runtime gives any other one as it says it, and only a VM that does not exist is
// absent from States.
const (
	Running State = "running"
	Stopped State = "stopped"
)

// Runtime is what the core asks of a runtime. A VM is named by the core.
type Runtime interface {
	// Check refuses a version that is not the pinned one, and a config that this runtime cannot honor.
	Check(ctx context.Context, c *config.Sandbox) error
	// Create makes a VM and starts it, with nothing of my machine inside and no way out but its port of the proxy.
	Create(ctx context.Context, vm string, c *config.Sandbox) error
	Start(ctx context.Context, vm string) error
	Stop(ctx context.Context, vm string) error
	// Delete deletes a VM, whatever its state. One that does not exist is no error: destroy may run twice.
	Delete(ctx context.Context, vm string) error
	// States lists the VMs of this runtime, others than this project's included.
	States(ctx context.Context) (map[string]State, error)
	// Audit reads from outside the VM what it shares with my machine and where its traffic goes, and refuses any
	// difference with what Create made.
	Audit(ctx context.Context, vm string) error
	// Run runs a command as the agent's user in a running VM, each argument passed as it is, and fails if it does. What it
	// writes comes from the VM: it is hostile.
	Run(ctx context.Context, vm string, in io.Reader, out io.Writer, command ...string) error
	// Terminal runs a command in the terminal of whoever runs the CLI.
	Terminal(ctx context.Context, vm string, command ...string) error
}
