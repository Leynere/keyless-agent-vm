# ADR 0003: the bot's GitHub token, and working from a fork

- **Status**: accepted on 2026-12-26
- **Decides**: [F3](../plan.md#f3-decision-github-identity), the token of each sandbox and fork mode (D10, D15)
- **Tested**: on 2026-12-26, from a Docker Sandboxes VM, on a public scratch repo where the bot has no role, working from its fork, the token held by a test proxy that refused no call to GitHub: the refusals below are GitHub's own

## Context

A sandbox needs one identity that writes: it pushes branches and opens pull requests. The agent is root in its VM and may obey a text it read, so the token has to be weak by itself, and stay out of the VM.

## Decision

1. **A classic token with the `public_repo` scope alone**, never `workflow`: one per sandbox, named after it, with an expiry. It reaches no private repo.
2. **I make it by hand**, signed in as the bot in my own session, since no API creates personal tokens. I hand it over as a one-time file, and revoke it by hand at `destroy`, which waits until GitHub answers 401.
3. **The proxy holds it.** It removes every login that the VM sends to GitHub, and adds the token on `api.github.com` and on git's own paths of `github.com` only.
4. **I sync the fork by hand**, signed in as the bot in my own session, each time a workflow changes on the upstream's `main`.

## Options

| | Works for a pull request from the fork | Why |
|---|---|---|
| **Classic, `public_repo`** | Yes | Chosen: everything needed passes, and no private repo is in reach |
| Classic, `repo` | Not tried | It adds the private repos, for nothing that fork mode needs |
| Fine-grained, on the fork | **No** | GitHub refuses to open a pull request on a repo where the bot has no role (REST: 403; GraphQL: "not accessible") |
| `gh auth login` by device code | Not tried | It asks for wider scopes, and the classic token was enough |

## Results

With `public_repo`:

| Tried as the bot | Result |
|---|---|
| Push a branch to the fork, with `git` | Works, also with a full pack (`--no-thin`), which the proxy needs in order to read it |
| Open a pull request on the upstream with `gh`, comment on it | Works; "Allow edits by maintainers" is on by default |
| `gh pr list`, `gh pr diff` | Work |
| `gh pr view` | Fails: its default fields need the `read:org` scope. Reading it with `gh api` works; `gh pr view --json` with chosen fields should, and was not tried |
| Push a branch or a tag to the upstream, move its `main`, write a file | Refused |
| Merge a pull request, its own or mine; label one; edit mine; edit or delete my comment | Refused |
| Start a workflow, approve its own run, post a status, make a release, change a setting, list the secrets | Refused |
| Push a changed workflow to its fork, or write one through the API | Refused; for the push, GitHub says that the `workflow` scope is missing |
| Sync the fork (`merge-upstream`) once a workflow changed upstream | Refused (422) for want of that scope, and so is pushing a branch based on the new `main` |
| Once revoked | 401 |

On the upstream's side:

- **The workflows of the bot's pull request wait for my approval.**
- **Its approval of my pull request is accepted and does not count**: the review is still required, and the merge still blocked.
- **Its comment starts the `issue_comment` workflow**, which reads the commenter's permission, finds no more than `read`, and skips its privileged step.

The token was not found in the VM, searched as root: the environment of every process, the home folders, `/etc`, `/run` and the temporary folders. GitHub gives its expiry with each answer, in the `github-authentication-token-expiration` header.

**Not shown**: a push after a sync by hand, which M4 tries; and whether a fine-grained token can push to the fork, since the one push tried carried a changed workflow.

## Consequences

- **GitHub limits what the bot does to the upstream; the proxy limits the rest.** `public_repo` is not tied to a repo: by GitHub's own description of the scope, which the trial did not try, it also covers new public repos, comments on any public repo and the settings of the bot's fork. The proxy's list of writes is the only control there.
- **`github.repos` is enforced by the proxy alone**, for the same reason.
- **The agents' instructions say how to read a pull request without `read:org`**, a scope the token does not get.
- **The bot can be behind**: between a workflow's change on `main` and my sync, it cannot push a branch based on it. Its instructions say to stop and ask me.
- **`start` warns about a week before the token expires**, and a new one is handed over the same way.
- **A collaborator role, or a GitHub App, would be a new decision**, with collaborator mode ([Later](../plan.md#later)).
