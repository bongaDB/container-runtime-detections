# container-runtime-detections

Runtime threat detections for container environments (Docker / Kubernetes):
**Falco rules** + an **osquery query pack** covering the same threats, with a
demo script that triggers each one.

Detections: shell in a container, writes under `/etc`, Kubernetes service
account token access, crypto-miner patterns, and in-pod privilege escalation.

## Threat → detection → MITRE

| Threat | Falco rule | osquery query | MITRE |
| --- | --- | --- | --- |
| Shell spawned in container | `Shell Spawned In Container` | `shell_in_container` | T1059.004 |
| Write under `/etc` | `Write Below Etc In Container` | `write_below_etc` | T1098 |
| Service account token access | `Read Kubernetes Service Account Token` | `service_account_token_access` | T1528 |
| Crypto miner | `Crypto Miner Process In Container` | `crypto_miner_process` / `suspicious_outbound_mining_ports` | T1496 |
| Privilege escalation (tool) | `Privilege Escalation Tool In Container` | `privilege_escalation_tool` | T1548 |
| Privilege escalation (setuid root) | `Setuid Root In Container` | — | T1548 |
| Privileged container running | — | `running_privileged_containers` | T1611 |

## Repository layout

```
falco/container_threats_rules.yaml   # Falco rules (validated on 0.44.1)
osquery/container_threats_pack.json  # osquery query pack (validated on 5.15.0)
test/trigger-detections.sh           # demo: triggers each detection
```

## Falco: how to load

The rules file is self-contained (it defines the small macros it needs) and
requires the **container plugin**, which exposes the `container.*` fields.

1. Copy the rules into Falco's rules directory:

   ```bash
   cp falco/container_threats_rules.yaml /etc/falco/rules.d/
   ```

2. Make sure the container plugin is enabled (default in recent Falco packages).
   In `falco.yaml`:

   ```yaml
   load_plugins: [container]
   ```

3. Validate and run:

   ```bash
   falco --validate /etc/falco/rules.d/container_threats_rules.yaml
   falco            # or via the systemd unit / Helm chart
   ```

Falco needs its driver (modern eBPF / kmod) to read syscalls from the kernel.
On Kubernetes, deploy via the official Falco Helm chart and drop this file in as
a custom rules ConfigMap.

## osquery: how to load

1. Install osquery and enable process/file auditing. In `osquery.flags`:

   ```
   --disable_audit=false
   --audit_allow_config=true
   --audit_allow_sockets=true
   ```

   For the FIM-based queries, configure `file_paths` so `file_events` is
   populated — e.g. an `etc_changes` category covering `/etc`, and a path
   covering `/var/run/secrets/kubernetes.io`:

   ```json
   {
     "file_paths": {
       "etc_changes": ["/etc/%%"],
       "k8s_secrets": ["/var/run/secrets/kubernetes.io/%%"]
     }
   }
   ```

2. Reference the pack in `osquery.conf`:

   ```json
   {
     "packs": {
       "container_threats": "/etc/osquery/packs/container_threats_pack.json"
     }
   }
   ```

3. Restart `osqueryd`. Results flow to your configured logger / SIEM.

> On kernels ≥ 4.18 you can switch the process queries to the BPF table
> (`bpf_process_events`) instead of `process_events` for lower overhead.

## Demo

`test/trigger-detections.sh` performs benign actions that produce the detected
patterns (no real miner, no real escalation). Run it **inside a container that
Falco is watching**:

```bash
# standalone container
docker run --rm -it -v "$PWD/test:/test" alpine sh /test/trigger-detections.sh

# or an existing pod
kubectl exec -it <pod> -- sh /test/trigger-detections.sh
```

Then check `falco` output (or `journalctl -u falco`) and your osquery results.
The script prints which rule each step should trigger.

## Testing status

- **Falco rules: validated with the real engine, Falco 0.44.1 (engine 0.62.0),
  container plugin 0.7.1 loaded — `falco --validate` returns `Ok` with zero
  warnings.** Validation caught and fixed two real issues: the
  `required_engine_version` now uses `x.y.z` semver (the bare `0.31` form is
  rejected by current Falco), and the deprecated `evt.dir` filter was removed
  (on current Falco `evt.dir=>` is always false, which would have made the
  setuid rule dead).
- **osquery pack: every query validated against osquery 5.15.0** (`osqueryd -S`);
  all tables and columns exist and the SQL parses (0 errors). JSON pack
  structure validated.
- **Demo script:** passes `bash -n` and runs cleanly end-to-end.

What was **not** done here: Falco reads kernel syscalls and osquery's audit
tables need the kernel audit subsystem, both of which require a running host with
the driver loaded (plus Docker/k8s for container context). That live,
alert-firing run is on your side — load the rules/pack on a real node and run the
demo script. The syntax, field names, plugin requirements, and engine behaviour
above were verified against the actual Falco and osquery binaries, not from
memory.

## Disclaimer

For authorized defensive use. The demo script is benign but generates
attacker-like telemetry; run it only where you expect and want these alerts.

## License

MIT.
