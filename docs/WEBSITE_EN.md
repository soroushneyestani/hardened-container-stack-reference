# Hardened Container Stack

A container can look restricted in a Compose file while the process sees different settings at runtime. I built Hardened Container Stack to make that distinction observable. It ships a small Go service, a minimal Linux container and an isolated verification workflow that records what the kernel, Docker and the image scanner actually report.

## A workload small enough to understand

The service answers two HTTP routes. The root route identifies the service, and `/healthz` reports readiness. Bounded HTTP inputs and timeouts, structured lifecycle logs, and graceful shutdown exercise relevant service behavior without introducing a database, credentials or external integrations. The workload makes a good fixture for teaching container controls and evaluating a deployment template before adapting it to another application.

One Go binary handles three roles. It serves HTTP by default, checks readiness from inside the container when invoked with `healthcheck`, and reads security properties when invoked with `inspect` on Linux. That design avoids shipping a shell or a separate health client. The inspection command runs through Docker exec, where the operator already controls the container, and keeps runtime policy information out of the HTTP interface.

## One executable and two images

The Docker build compiles a static binary with a digest-pinned Go builder. One stage retains the build environment for comparison. A scratch stage copies only the executable and an empty marker used to verify the filesystem policy. Both stages use the same executable. The comparison can therefore attribute the major size difference to the retained builder files rather than to differences in application features or compilation.

Scratch fits this workload because the executable uses no dynamic C library and has no need for certificate files, package management, a shell or persistent data. Those details matter when reusing the pattern. A workload with different operating requirements needs an appropriate runtime base and complete license handling. I record logical Docker image size and root filesystem layers. Registry transfer sizes and shared storage consumption measure different things.

## Checking restrictions where they take effect

Compose publishes the service on IPv4 loopback, sets a non-root UID and GID, makes the root filesystem read-only, drops capabilities, enables no-new-privileges, and applies memory, CPU and PID limits. Docker's default Linux seccomp filter stays in place. The service needs neither host mounts nor a Docker socket.

The verifier compares declared settings with running process and cgroup state. The application owns the probe marker, so the write-open check can distinguish a read-only filesystem from an ordinary ownership error. A second synthetic, network-isolated container uses the same restricted identity and a writable root as a negative control. The check reads enforced cgroup values without trying to exhaust the host.

Health and restart are measured separately. The test briefly pauses the owned process, waits for the health check to detect the failure, resumes the same process, and observes recovery. The restart setting applies to a process that actually exits with a failure status. The lifecycle checks also cover a clean stop and start.

## Verifying the build and vulnerability gate

The verification captures the source revision, pinned inputs and environment. It compares image IDs and root filesystem layer hashes from two isolated builds of the same source under the same settings. This is a narrower and more useful reproducibility claim than promising identical archive bytes across every builder. The separately generated source checksum lets a reviewer verify the exact source download.

The image scan uses a pinned Trivy binary. Its Go analyzer can read the toolchain-derived metadata from the binary even though the image contains no distribution package inventory. Missing or invalid evidence fails the gate, as do HIGH and CRITICAL findings, including unfixed entries. Recording the advisory database snapshot gives a later reviewer the context needed to interpret a changed result.

The command set and checks are available in the [verification guides](README.md). The [release evidence guide](RELEASE_EVIDENCE.md) explains where the reports record results and source identity.

## What the evidence covers

The project demonstrates particular controls for a synthetic stateless service on a trusted Linux Docker environment. The Compose defaults restrict the service's exposure on the host. The daemon, host kernel, upstream build inputs and scanner still have to be trusted. Authentication, TLS, application storage, container egress policy and multi-tenant isolation are separate engineering concerns. The [threat model](THREAT_MODEL.md) documents the assumptions behind each control.

The design is reusable because the controls have observable outcomes. A learner or reviewer can inspect the UID, capability masks, read-only marker, resource limits, health transitions, image layers and scanner report from the same source and test environment.
