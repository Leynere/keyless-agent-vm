# Has everything in the VM trust the sandbox's proxy and go through it. Run at each start: a second run changes nothing.
# $1: the certificate authority of the proxy.
set -euo pipefail
put() { printf '%s\n' "$2" | sudo install -D -m 644 /dev/stdin "$1"; }

put /usr/local/share/ca-certificates/keyless-agent-vm.crt "$1"
sudo update-ca-certificates > /dev/null 2>&1

# sbx sets these for its own proxy, which refuses everything here, and its own authority. Read by every bash (BASH_ENV) and
# login shell; the first one sets what the programs under it inherit, and changes nothing that is set later.
put /etc/keyless-agent-vm.sh '[ "${KEYLESS_AGENT_VM-}" = 1 ] || {
    export KEYLESS_AGENT_VM=1
    export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
    export CURL_CA_BUNDLE=$SSL_CERT_FILE REQUESTS_CA_BUNDLE=$SSL_CERT_FILE NODE_EXTRA_CA_CERTS=$SSL_CERT_FILE
    export NO_PROXY=localhost,0.0.0.0,127.0.0.0/8,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,.svc,.cluster.local
    export no_proxy=$NO_PROXY
    export PATH="${HOME-}/.local/bin:$PATH"
    unset JAVA_TOOL_OPTIONS GH_TOKEN MCP_GATEWAY_URL MCP_SENTINEL_TOKEN_NAME PROXY_CA_CERT_B64
}'
line='. /etc/keyless-agent-vm.sh'
grep -qxF "$line" /etc/sandbox-persistent.sh || echo "$line" | sudo tee -a /etc/sandbox-persistent.sh > /dev/null
. /etc/keyless-agent-vm.sh

# The containers get the proxy too. They do not all resolve its name, so it is given by its address.
address=$(getent ahostsv4 host.docker.internal | awk 'NR == 1 { print $1 }')
proxy=${HTTPS_PROXY/host.docker.internal/$address}
config=$HOME/.docker/config.json
mkdir -p "$HOME/.docker" "$HOME/work" "$HOME/inbox"
jq -e 'type == "object"' "$config" > /dev/null 2>&1 || echo '{}' > "$config"
jq --arg proxy "$proxy" --arg none "$NO_PROXY" \
    '.proxies.default = {httpProxy: $proxy, httpsProxy: $proxy, noProxy: $none}' "$config" > "$config.new"
mv -f "$config.new" "$config"
