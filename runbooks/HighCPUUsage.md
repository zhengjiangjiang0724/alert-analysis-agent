# Runbook: High CPU Usage

## Problem

One or more application instances are reporting CPU usage above the defined threshold (default: 90% sustained for 5 minutes). This can lead to increased latency, request timeouts, and potential cascading failures.

**Common Causes:**
- Runaway process or infinite loop
- Memory leak causing excessive garbage collection
- Unexpected traffic spike
- Background job consuming resources
- Cryptomining or compromised workload

## Impact

| Severity | Description |
|----------|-------------|
| **P1 - Critical** | Service unavailable or severe degradation affecting all users |
| **P2 - High** | Noticeable latency increase, some requests timing out |
| **P3 - Medium** | Elevated CPU but service still functional with minor delays |

**Affected Components:**
- Application pods on the affected node(s)
- Upstream services depending on timely responses
- Downstream consumers if the service is a producer

**Estimated Blast Radius:**
- Single instance: ~25% capacity reduction (4-replica deployment)
- Multiple instances: potential full outage if auto-scaling is saturated

## Steps

### 1. Triage & Assess Severity

```bash
# Check current CPU usage across all pods
kubectl top pods -n <namespace> -l app=<service-name>

# Identify which pods are affected
kubectl get pods -n <namespace> -l app=<service-name> -o wide

# Check node-level CPU
kubectl top nodes
```

- [ ] Confirm CPU usage is above threshold
- [ ] Determine how many instances are affected
- [ ] Check if auto-scaler has kicked in

### 2. Gather Diagnostics

```bash
# Get recent logs from affected pod
kubectl logs -n <namespace> <pod-name> --tail=200

# Profile CPU if pprof endpoint is available
curl http://<pod-ip>:8080/debug/pprof/profile?seconds=30 > cpu.prof

# Check for recent deployments
kubectl rollout history deployment/<deployment-name> -n <namespace>
```

- [ ] Review logs for errors or unusual patterns
- [ ] Capture CPU profile if possible
- [ ] Note any recent deployments or config changes

### 3. Mitigate

**Option A: Scale Up (quick relief)**
```bash
kubectl scale deployment/<deployment-name> -n <namespace> --replicas=<desired>
```

**Option B: Restart affected pods (if stuck process)**
```bash
kubectl delete pod <pod-name> -n <namespace>
```

**Option C: Rollback (if caused by recent deployment)**
```bash
kubectl rollout undo deployment/<deployment-name> -n <namespace>
```

**Option D: Throttle traffic (if traffic spike)**
```bash
# Apply rate limiting via ingress annotation or service mesh policy
kubectl annotate ingress <ingress-name> nginx.ingress.kubernetes.io/limit-rps="10"
```

- [ ] Choose and execute appropriate mitigation
- [ ] Verify CPU usage decreases after mitigation
- [ ] Monitor for 10 minutes to confirm stability

### 4. Post-Incident

- [ ] Create incident report
- [ ] Schedule root-cause analysis meeting
- [ ] Update monitoring thresholds if needed
- [ ] Add or update runbook entries based on findings
- [ ] Consider adding auto-scaling or resource limit adjustments

## Rollback

If mitigation steps introduce new issues:

1. **If you scaled up** and it caused resource pressure on the cluster:
   ```bash
   kubectl scale deployment/<deployment-name> -n <namespace> --replicas=<original>
   ```

2. **If you restarted pods** and they crash-loop:
   ```bash
   # Check crash logs
   kubectl logs <pod-name> -n <namespace> --previous
   # Rollback to previous version
   kubectl rollout undo deployment/<deployment-name> -n <namespace>
   ```

3. **If you rolled back** and the previous version has known bugs:
   ```bash
   # Re-deploy the newer version
   kubectl rollout undo deployment/<deployment-name> -n <namespace> --to-revision=<revision>
   ```

4. **If rate limiting** is blocking legitimate traffic:
   ```bash
   kubectl annotate ingress <ingress-name> nginx.ingress.kubernetes.io/limit-rps-
   ```

**Escalation Path:**
1. On-call SRE → Team Lead
2. If unresolved in 15 min → Engineering Manager
3. If customer-facing outage → Incident Commander + StatusPage update
