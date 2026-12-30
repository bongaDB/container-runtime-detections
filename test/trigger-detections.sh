#!/usr/bin/env bash
#
# Demo scenario: trigger each container-runtime detection.
#
# These actions are intentionally benign (no real miner, no real escalation);
# they only produce the syscalls/process-exec patterns that Falco and osquery
# detect. Run this INSIDE a container that Falco is monitoring, e.g.:
#
#   docker run --rm -it -v "$PWD/test:/test" alpine sh /test/trigger-detections.sh
#   # or, into an existing pod:
#   kubectl exec -it <pod> -- sh /test/trigger-detections.sh
#
# Then check Falco output / your osquery results. Each step prints which rule it
# should light up.
set -u

echo "=============================================="
echo " container-runtime-detections :: trigger demo"
echo " (run this inside a Falco-monitored container)"
echo "=============================================="

say() { echo; echo ">>> $1"; }

# 1) Shell in container -----------------------------------------------------
say "[1] Shell in container  -> Falco: 'Shell Spawned In Container' / osquery: shell_in_container"
# Simply invoking a shell is the trigger. Spawn a child shell explicitly.
sh -c 'echo "   (spawned a child shell)"'

# 2) Write below /etc -------------------------------------------------------
say "[2] Write below /etc    -> Falco: 'Write Below Etc In Container' / osquery: write_below_etc"
# Append a harmless marker to a file under /etc (persistence-style tampering).
echo "# siem-demo marker $(date +%s)" >> /etc/motd 2>/dev/null \
  && echo "   wrote /etc/motd" \
  || echo "   (could not write /etc/motd; try /etc/ as root)"

# 3) Service account token access ------------------------------------------
say "[3] SA token access     -> Falco: 'Read Kubernetes Service Account Token' / osquery: service_account_token_access"
SA_TOKEN="/var/run/secrets/kubernetes.io/serviceaccount/token"
if [ -f "$SA_TOKEN" ]; then
    cat "$SA_TOKEN" > /dev/null && echo "   read $SA_TOKEN"
else
    # Simulate the path so the demo works outside k8s too.
    mkdir -p /var/run/secrets/kubernetes.io/serviceaccount 2>/dev/null
    echo "demo.token.value" > "$SA_TOKEN" 2>/dev/null
    cat "$SA_TOKEN" > /dev/null 2>&1 && echo "   simulated + read $SA_TOKEN" \
        || echo "   (could not access SA token path)"
fi

# 4) Crypto miner pattern ---------------------------------------------------
say "[4] Crypto miner        -> Falco: 'Crypto Miner Process In Container' / osquery: crypto_miner_process"
# Create a harmless binary named like a miner and run it (no mining happens).
MINER=/tmp/xmrig
cat > "$MINER" <<'EOF'
#!/bin/sh
echo "   (fake xmrig: does nothing)"
EOF
chmod +x "$MINER" 2>/dev/null
"$MINER" 2>/dev/null || sh "$MINER"
# Also exercise the cmdline pattern (stratum+tcp) without a miner binary.
sh -c 'true --url stratum+tcp://pool.example:3333 >/dev/null 2>&1 || true'
echo "   emitted miner name + stratum+tcp cmdline"

# 5) Privilege escalation ---------------------------------------------------
say "[5] Privilege escalation -> Falco: 'Privilege Escalation Tool In Container' / osquery: privilege_escalation_tool"
if command -v sudo >/dev/null 2>&1; then
    sudo -n true 2>/dev/null; echo "   invoked sudo"
elif command -v su >/dev/null 2>&1; then
    echo "" | su root -c true 2>/dev/null; echo "   invoked su"
else
    # Create a stub named 'sudo' so the process-name rule still triggers.
    printf '#!/bin/sh\necho "   (stub sudo)"\n' > /tmp/sudo
    chmod +x /tmp/sudo 2>/dev/null && /tmp/sudo
fi

echo
echo "=============================================="
echo " Done. Expected Falco rules:"
echo "   Shell Spawned In Container (WARNING)"
echo "   Write Below Etc In Container (ERROR)"
echo "   Read Kubernetes Service Account Token (WARNING)"
echo "   Crypto Miner Process In Container (CRITICAL)"
echo "   Privilege Escalation Tool In Container (ERROR)"
echo "=============================================="
