# Installs Claude Code and its settings. Run at each start: a second run changes nothing.
# $1: the version, $2 and $3: the checksum of its x64 and arm64 programs, $4: the managed settings, $5: the MCP servers.
# Its input: a tar of what goes in the home folder.
set -euo pipefail
case $(uname -m) in
x86_64) platform=linux-x64 sum=$2 ;;
aarch64 | arm64) platform=linux-arm64 sum=$3 ;;
*) echo "Claude Code has no program for this machine" >&2; exit 1 ;;
esac
pinned() { [ -f "$1" ] && echo "$sum  $1" | sha256sum -c --status; }
program=$HOME/.local/share/claude/versions/$1
if ! pinned "$program"; then
    mkdir -p "$(dirname "$program")"
    new=$(mktemp "$program.XXXXXX")
    trap 'rm -f "$new"' EXIT
    curl -fsS --retry 3 --connect-timeout 20 -o "$new" "https://downloads.claude.ai/claude-code-releases/$1/$platform/claude"
    pinned "$new" || { echo "the download of Claude Code $1 does not match its checksum" >&2; exit 1; }
    chmod 755 "$new"
    mv -f "$new" "$program"
fi
mkdir -p "$HOME/.local/bin"
ln -sfn "$program" "$HOME/.local/bin/claude"

printf '%s\n' "$4" | sudo install -D -m 644 /dev/stdin /etc/claude-code/managed-settings.json
tar -x --no-same-owner -C "$HOME"

# Its first-run questions, answered, for the sandbox's own work folder. A file that cannot be read is put aside.
state=$HOME/.claude.json
jq -e 'type == "object"' "$state" > /dev/null 2>&1 || {
    [ ! -s "$state" ] || mv -f "$state" "$state.unreadable"
    echo '{}' > "$state"
}
umask 077
jq --arg work "$HOME/work" --argjson servers "$5" '
    .hasCompletedOnboarding = true | .remoteDialogSeen = true | .theme //= "dark"
    | .projects[$work].hasTrustDialogAccepted = true
    | .mcpServers = (.mcpServers // {}) + $servers' "$state" > "$state.new"
mv -f "$state.new" "$state"
