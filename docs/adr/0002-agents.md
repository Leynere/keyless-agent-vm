# ADR 0002: Claude Code in the VM, its login held and confined by the proxy

- **Status**: accepted on 2026-12-26
- **Decides**: [F2](../plan.md#f2-decision-agents-in-the-vm), how Claude Code logs in, stays reachable and is kept to its own work (D2, D14)
- **Tested**: Claude Code 2.1.357 in Docker Sandboxes 0.57.0, on an organization account I am allowed to use, from 2026-12-23 to 2026-12-26, with a test proxy

## Context

The Claude login is the most valuable secret of a sandbox. It is not limited to a project, and it also opens the account's cloud sessions, connectors, other sessions, skills and triggers. The agent is root in the VM, so nothing set inside is a control. F1 showed that the proxy can hold the login; F2 asks whether it can also keep it to Claude Code's own work and remote control.

## Decision

1. **The proxy holds every Claude secret**, the VM only placeholders: the login, and remote control's own secrets (the environment's key, each session's token, the trusted device's token).
2. **On Anthropic's hosts, the proxy passes a list of calls and refuses the rest.** The list is data of the agent adapter, since these paths are undocumented.
3. **A remote-control environment (what registers the sandbox with claude.ai) or session passes only if this sandbox's proxy saw Anthropic create it for this sandbox**, so a sandbox can neither take another's work nor reach my other sessions.
4. **The sandboxes keep the organization account** (D14), since the proxy confines its login; a personal account once that ends.
5. **Sandboxes run with permission prompts off** (`bypassPermissions`) unless the sandbox's setup folder says otherwise. The agent has full control of its VM, and the limits come from the VM, its identities and the proxy, not from prompts. The price: nothing asks before an agent deletes its own work or pushes to its own branches.

## Results

| Question | Result |
|---|---|
| Sign-in | `claude auth login` in the VM prints a link. It is opened elsewhere and the code typed back, so no claude.ai session is left under the CLI's account |
| The sign-in's link and code (2.1.357 for Windows, on 2026-12-26, offline against a fake server) | The link is `https://claude.ai/oauth/authorize?z-<challenge>`, with no other parameter: the challenge is the S256 one of the `code_verifier` that Claude Code sends later. What is typed back must hold a `#`, or Claude Code refuses it before any call. It sends the part before the `#` as the code, and a `state` of its own, not the one typed. What Anthropic does with a link and a `state` made by the proxy is **not tried** |
| Secrets in the VM | Placeholders only, in the files and process environments read as root after a session. Claude Code also keeps signed copies of the settings it fetches for the account, which name it and give no access |
| Renewal | Through the proxy, with no new sign-in, also after a reboot. The old access token is refused at once, so a call already on its way fails and is sent again |
| Revocation | `claude auth logout` asks Anthropic to revoke the login, through the proxy; the login is refused afterwards (401). The call must say which kind of token it revokes: without it, Anthropic answers 400 and the login stays valid |
| Remote control | Started from outside in `tmux`, with nobody attached. It gives up after about 10 minutes without network. A script that starts it again brought it back 8 to 11 s after an 11-minute loss |
| Telemetry | Left on in Claude Code, since remote control stops without it. The proxy passes the feature flags (`/api/eval/<client key>`, on Anthropic's own API host) and refuses the uploads, Anthropic's and Datadog's, with no visible effect |
| Refused at the proxy, with the managed settings removed as root | 32 calls of 32: the account's sessions, messages to them, cloud sessions, other environments, triggers, connectors, skills, plugins, artifacts, files, the creation of an API key, a sign-in from inside, Anthropic's own MCP servers |
| Claude Code's own commands, same conditions | A message to a cloud session is refused. `claude --cloud` and `claude --teleport` stopped at an earlier check, so they show nothing by themselves; the calls behind them are among the 32 |
| A session started from the app, with all this refused | Works: files, web search, a page fetched. No connector. Anthropic's own MCP servers are announced, with no tool |
| Tools run on Anthropic's side | Web search works, and the proxy's log shows only that it was used. `advisor` is used by default. A question that names remote MCP servers is refused |
| Two sandboxes | No Claude state shared on disk. Each reaches only its own proxy port |
| Messages between sessions | With the managed settings, `ListAgents` and `SendMessage` are not offered to Claude. With the refusals taken off on purpose, a sandbox could list the account's sessions; it sent no message, so a refusal on the receiving side is **not proven** |
| Settings in force | Where no organization's policy ranks above them, the managed settings win over the user's, and `/status` names them as the source in force |
| My setup folder | Instructions, settings, a skill, a hook used. MCP servers go into `~/.claude.json`, and connect once the work folder is trusted |
| Permission modes | Remote control starts in `default` and in `bypassPermissions`, as an agent user with passwordless `sudo`. The modes the app offers were not noted |

## Consequences

- **The list of calls can break with any Claude Code update**: its version is pinned, and a new one goes through these checks first.
- **`destroy` logs out through the proxy**, then checks that the login is refused before it deletes the proxy's copy.
- **The proxy reads the answers that carry a secret** and gives placeholders back; an answer it cannot read is blocked, not passed on.
- **The proxy refuses with 403, never 401**, which sets off a renewal of the login, and adds the login only to a call that asks for one.
- **The first-start check of Claude Code** (`GET platform.claude.com/v1/oauth/hello`) passes, with no login: without it, an interactive start stops there.
- **The script that restarts remote control waits between tries and does not give up**: a restart right after a stop is refused once by Anthropic (409).
- **Each sandbox enrolls a trusted device** on the account, no longer listed on claude.ai after the logout.
- **The managed settings stay a first guard**: they keep the tools out of Claude's sight; the proxy makes the refusal hold.

## Holes found and fixed in the test proxy, to keep as tests in M4

- A name given twice in a JSON body, which the proxy and Anthropic could read differently.
- An id written with `\u` escapes.
- A host name with a final dot.
- Logout refused, which would have left the login valid.
