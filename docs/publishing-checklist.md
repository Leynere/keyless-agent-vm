# Publishing checklist

This repo is public from its first commit ([D4](plan.md#decisions)). Everything written for it goes through this list before it is committed, posted or attached: the plan, an ADR, an issue, a comment or a pull request description, a workflow log, a test output, a screenshot. What it finds is replaced by a placeholder.

My own git hook already refuses a commit holding a value from my forbidden-values list, or a secret gitleaks finds ([Repo and publication](plan.md#repo-and-publication)). This list covers what the hook cannot know, and everything that never goes through a commit (issues, comments, logs, screenshots). From M7, agents follow it too, through this repo's agent instructions, and the proxy checks their writes against the same forbidden values.

## What stays out

1. **My infrastructure's identifiers**: IP addresses (public and private, IPv6 prefixes), host names, domain and zone names, the ports I actually use, VPS, cluster, namespace and service names, account, zone and project ids.
2. **Accounts**: names and handles of every account but this repo's owner (the bot's, until it shows on its own with its fork in F5; the CLI's Windows account, Docker, Bitwarden, claude.ai), email addresses, aliases and forwards.
3. **The organizations I work for or with**: their names, people, repos and data, and anything that tells which organization's Claude account the sandboxes use: the plan says "an organization account I am allowed to use".
4. **My machine and my network**: the machine's name, its user names, its specs (CPU, RAM, disks), what is installed on it, paths that name a user or a private folder; my router, my internet provider, my local network's addresses and layout.
5. **Secrets**: tokens, keys, passwords, recovery codes, cookies, session ids, the `age` private key; in a log, the headers and URLs that carry them.
6. **Private repos**: the names and contents of my private config repo and of any other private repo.
7. **My own password manager**: never named; the plan says "my password manager".
8. **The current state of my real accounts, machine or network**: a finding about them is written as a general limit ("a folder made at a drive's root is often writable by every account"), never as what mine are today; an open weakness is published only once it is fixed.

Fine to publish: the services the design names (GitHub, Cloudflare, OVH, Docker, Claude, and Bitwarden as the CLI's separate store), tool versions, the dates of decisions, and the numbers measured in the trials, given as what the sandboxes use, never as my machine's specs.

## Placeholders

| What | Use |
|---|---|
| IPv4 address | `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` (RFC 5737) |
| IPv6 address | `2001:db8::/32` (RFC 3849) |
| Domain or host | `example.com`, `example.net`, `example.org`, or a name under `.example` (RFC 2606) |
| Repo | `<owner>/<repo>` |
| Anything else | a name in angle brackets: `<host>`, `<zone>`, `<port>`, `<bot>`, `<sandbox>` |

Generic addresses that a test or a rule is about (`127.0.0.1`, `10.0.0.0/8`, `::1`) stay as they are; addresses of my own network never appear, even in a private range.

## Before each kind of write

- **A commit**: read the diff against the list; the hook then checks the forbidden values and runs gitleaks.
- **An issue, a comment, a pull request description**: no hook sees them, so read them before posting.
- **A log, a test output, a command's output** pasted or attached (the trials' write-ups, M8's log): replace the identifiers first, and drop the lines you do not need.
- **Claude Code's and claude.ai's own screens**: `/status`, `claude auth status` and claude.ai's pages show the organization's name and the account's email; cut them from any output or screenshot.
- **A screenshot**: crop browser tabs, bookmarks, account menus, notifications and terminal prompts (they show user and host names).
