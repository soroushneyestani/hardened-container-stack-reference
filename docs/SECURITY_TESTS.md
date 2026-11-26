# Security verification

The tests pair configuration review with behavioral evidence from an isolated synthetic workload. Native Go tests exercise handler and application behavior. The Linux runtime harness requires a local Docker socket, the Docker Buildx driver, Compose v2, cgroup v2, Python 3.11 or later, and the [pinned scanner](VULNERABILITY_SCAN.md).

```bash
go test ./...
python3 -B scripts/verify_runtime.py --output bin/verify/runtime \
  --revision "$(git rev-parse HEAD)" --trivy /path/to/verified/trivy
```

Use a clean Git checkout when collecting evidence for a named revision. The runtime harness uses isolated project and image names. Keep `runtime.json`, `commands.log` and the `scan/` reports with the source revision and environment to distinguish observed outcomes from expected policy.

| Check | Expected observation |
| --- | --- |
| Compose operation | Resolved configuration is valid, only the IPv4 loopback host port is published, and both HTTP routes respond. |
| Runtime identity | PID 1 reports UID and GID 65532, all observed capability masks zero, no-new-privileges enabled and seccomp filter mode. |
| Filesystem and mounts | The running service cannot open its dedicated marker for write, the Docker socket is absent, and no host mounts are configured. |
| Negative control | A separate, non-root, network-isolated comparison container with a writable root can open the marker for write and is rejected by the read-only policy check. |
| Resource settings | The Docker configuration and cgroup readings match the configured memory, CPU and PID limits. |
| Health failure and recovery | Briefly suspend the owned test service process, observe unhealthy status without a restart, resume the same process, and wait for healthy status. |
| Graceful lifecycle | Stop the owned service, observe a successful exit, start it again, and wait for healthy status. |
| Build structure and scan | Compare the baseline and minimal images, independently rebuild the runtime, and store the required scanner evidence. |

The resource checks read effective limits. The health fault targets only PID 1 in the harness's uniquely named synthetic container. Use an isolated Docker environment on a shared workstation. The [release evidence guide](RELEASE_EVIDENCE.md) identifies the reports containing results and environment versions.
