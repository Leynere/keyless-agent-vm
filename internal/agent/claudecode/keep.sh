# Keeps Claude Code reachable from the app. It gives up after ten minutes without network, and this never does.
# $1: the name of the sandbox, $2: the permission mode.
trap : INT
wait=5
while :; do
    begin=$SECONDS
    claude remote-control --name "$1" --permission-mode "$2" --spawn same-dir
    code=$?
    if [ $((SECONDS - begin)) -gt 60 ]; then wait=5; fi
    echo "Remote control ended (exit $code). It starts again in $wait s."
    sleep "$wait"
    wait=$((wait < 40 ? wait * 2 : 60))
done
