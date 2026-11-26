#!/usr/bin/env python3
"""Verify the Linux container contract in isolated, run-owned Docker resources."""

import argparse
import hashlib
import http.client
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid


ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
MEMORY = 64 * 1024 * 1024
NANO_CPUS = 500_000_000
PIDS = 64
USER = "65532:65532"
PROBE = "/runtime-probe"
OWNER_LABEL = "io.hardenedcontainerstack.verification"
VERIFIED_SOURCE_PATHS = (
    ".dockerignore", "Dockerfile", "compose.yaml", "go.mod", "cmd",
    "scripts/scan_image.py", "scripts/verify_runtime.py",
)
RESPONSES = {
    "/": {"service": "hardened-container-stack", "status": "ok"},
    "/healthz": {"status": "ready"},
}
SCAN_ARTIFACTS = ("scan.json", "scan-summary.json", "scan-summary.txt")
HOST_CONTROL_FIELDS = (
    "Binds", "CapAdd", "CapDrop", "CgroupnsMode", "DeviceRequests", "Devices",
    "IpcMode", "Memory", "Mounts", "NanoCpus", "NetworkMode", "PidMode", "PidsLimit",
    "PortBindings", "Privileged", "ReadonlyRootfs", "RestartPolicy", "SecurityOpt",
    "Tmpfs", "UTSMode", "VolumesFrom",
)


class VerificationError(RuntimeError):
    """A command or a condition required by the runtime contract failed."""


def require(condition, message):
    if not condition:
        raise VerificationError(message)


class Commands:
    def __init__(self, output):
        self.log = output / "commands.log"
        self.log.write_text("", encoding="utf-8")

    def run(self, *args, timeout=15, env=None, binary=False, log_stdout=True):
        command = [str(argument) for argument in args]
        with self.log.open("a", encoding="utf-8") as log:
            log.write(f"$ {json.dumps(command)}\n")
            log.flush()
            try:
                result = subprocess.run(
                    command,
                    cwd=ROOT,
                    env=env,
                    check=False,
                    capture_output=True,
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired as error:
                log.write(f"command timed out after {timeout}s\n")
                raise VerificationError(f"{command[:3]} timed out after {timeout}s") from error
            except OSError as error:
                log.write(f"{error}\n")
                raise VerificationError(f"cannot run {command[0]}: {error}") from error
            if binary:
                log.write(f"[{len(result.stdout)} binary stdout bytes]\n")
            elif log_stdout:
                log.write(result.stdout.decode("utf-8", errors="replace"))
            log.write(result.stderr.decode("utf-8", errors="replace"))
            log.write(f"\nexit={result.returncode}\n")
        require(result.returncode == 0, f"{command[:3]} failed, see {self.log}")
        if binary:
            return result.stdout
        return result.stdout.decode("utf-8").strip()

    def record(self, label, data):
        with self.log.open("a", encoding="utf-8") as log:
            log.write(f"{label}: {json.dumps(data)}\n")


def docker(commands, *args, **kwargs):
    return commands.run("docker", *args, **kwargs)


def inspect(commands, kind, name):
    data = json.loads(docker(commands, kind, "inspect", "--format", "{{json .}}", name,
                            log_stdout=kind != "container"))
    if kind != "container":
        return data

    # Docker can inject credentials via client proxy and daemon logging settings.
    config = data["Config"]
    labels = config.get("Labels") or {}
    controls = {
        "Image": data["Image"],
        "RestartCount": data["RestartCount"],
        "Config": {
            "User": config["User"],
            "Healthcheck": config.get("Healthcheck"),
            "StopTimeout": config.get("StopTimeout"),
            "Labels": {
                key: labels.get(key) for key in (
                    "com.docker.compose.project", "com.docker.compose.service",
                )
            },
        },
        "HostConfig": {field: data["HostConfig"].get(field) for field in HOST_CONTROL_FIELDS},
        "Mounts": data["Mounts"],
        "NetworkSettings": {"Ports": data["NetworkSettings"]["Ports"]},
        "State": data["State"],
    }
    commands.record("Docker container controls", controls)
    return controls


def build_image(commands, target, tag):
    docker(
        commands, "buildx", "build",
        "--platform", "linux/amd64", "--load", "--no-cache",
        "--provenance=false", "--sbom=false", "--build-arg", "SOURCE_DATE_EPOCH=0",
        "--target", target, "--tag", tag, ".", timeout=300,
    )
    image = inspect(commands, "image", tag)
    require(image["Os"] == "linux" and image["Architecture"] == "amd64",
            f"{target} image is not linux/amd64")
    return {
        "id": image["Id"],
        "size_bytes": image["Size"],
        "rootfs_diff_ids": image["RootFS"]["Layers"],
        "user": image["Config"]["User"],
        "entrypoint": image["Config"]["Entrypoint"],
    }


def runtime_files(commands, tag):
    with tempfile.TemporaryDirectory(prefix="hardened-stack-image-") as temp:
        archive_path = Path(temp) / "runtime.tar"
        docker(commands, "image", "save", "--output", archive_path, tag, timeout=30)
        with tarfile.open(archive_path, "r:*") as archive:
            with archive.extractfile("manifest.json") as manifest_file:
                manifests = json.load(manifest_file)
            require(len(manifests) == 1, "runtime save must contain exactly one image")
            files = {}
            for layer in manifests[0]["Layers"]:
                with archive.extractfile(layer) as layer_file:
                    with tarfile.open(fileobj=layer_file, mode="r|*") as layer_tar:
                        for member in layer_tar:
                            path = PurePosixPath(member.name).as_posix()
                            if member.isdir() and path == ".":
                                continue
                            require(member.isfile() and path not in files,
                                    f"unexpected runtime filesystem entry {path}")
                            require(path in {"stack", PROBE.lstrip("/")},
                                    f"unexpected runtime file {path}")
                            with layer_tar.extractfile(member) as content:
                                digest = hashlib.file_digest(content, "sha256").hexdigest()
                            files[path] = {
                                "sha256": digest, "bytes": member.size,
                                "uid": member.uid, "gid": member.gid, "mode": oct(member.mode),
                            }
        require(set(files) == {"stack", PROBE.lstrip("/")}, "missing expected runtime files")
        require(files["stack"]["bytes"] > 0 and int(files["stack"]["mode"], 8) & 0o001,
                "runtime executable must be present and executable as the non-root user")
        marker = files[PROBE.lstrip("/")]
        require(marker["uid"] == marker["gid"] == 65532 and marker["bytes"] == 0
                and int(marker["mode"], 8) & 0o200, "invalid application-owned probe marker")
        return files


def executable_digest(commands, container):
    archive = docker(commands, "cp", f"{container}:/stack", "-", timeout=20, binary=True)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as stack_tar:
        entries = stack_tar.getmembers()
        require(len(entries) == 1 and entries[0].isfile(), "unexpected /stack copy")
        with stack_tar.extractfile(entries[0]) as binary:
            return hashlib.file_digest(binary, "sha256").hexdigest()


def container_inspection(commands, container):
    return json.loads(docker(commands, "exec", container, "/stack", "inspect"))


def runtime_violations(container, proc):
    config = container["Config"]
    host = container["HostConfig"]
    try:
        quota, period = map(int, proc["cpu_max"].split())
        kernel_cpu_limit = quota > 0 and quota * 2 == period
    except (KeyError, TypeError, ValueError):
        kernel_cpu_limit = False
    security_options = [option.replace("=", ":") for option in host["SecurityOpt"] or []]
    checks = {
        "configured user": config["User"] == USER,
        "read-only root filesystem": host["ReadonlyRootfs"] is True,
        "privileged mode disabled": host["Privileged"] is False,
        "all capabilities dropped": {cap.upper() for cap in host["CapDrop"] or []} == {"ALL"}
        and not host["CapAdd"],
        "no-new-privileges and default seccomp":
            any(option in {"no-new-privileges", "no-new-privileges:true"}
                for option in security_options)
            and not any(option.startswith("seccomp:") for option in security_options),
        "no mounted host resources": not any(
            host.get(key) for key in ("Binds", "Mounts", "Devices", "DeviceRequests", "Tmpfs",
                                      "VolumesFrom")
        ) and not container["Mounts"],
        "no shared host namespace": all(host[key] != "host" for key in (
            "PidMode", "IpcMode", "UTSMode", "NetworkMode", "CgroupnsMode",
        )),
        "Docker resource limits": (
            host["Memory"], host["NanoCpus"], host["PidsLimit"]
        ) == (MEMORY, NANO_CPUS, PIDS),
        "PID 1 user and group": (proc["uid"], proc["gid"]) == (65532, 65532),
        "PID 1 capabilities": all(int(proc[key], 16) == 0 for key in (
            "cap_eff", "cap_prm", "cap_bnd",
        )),
        "PID 1 no-new-privileges": proc["no_new_privs"] == 1,
        "PID 1 seccomp filtering": proc["seccomp"] == 2,
        "kernel memory limit": proc["memory_max"] == str(MEMORY),
        "kernel CPU limit": kernel_cpu_limit,
        "kernel PID limit": proc["pids_max"] == str(PIDS),
        "Docker socket absent": proc["docker_socket"] is False,
        "application marker read-only": proc["write_probe"] == "read-only",
    }
    return [name for name, passed in checks.items() if not passed]


def expect_runtime_controls(container, proc):
    violations = runtime_violations(container, proc)
    require(not violations, f"runtime controls rejected: {', '.join(violations)}")


def control_evidence(container, proc):
    config = container["Config"]
    host = container["HostConfig"]
    return {
        "image_id": container["Image"],
        "docker_user": config["User"],
        "readonly_rootfs": host["ReadonlyRootfs"],
        "privileged": host["Privileged"],
        "cap_add": host["CapAdd"] or [],
        "cap_drop": host["CapDrop"],
        "security_opt": host["SecurityOpt"],
        "memory_bytes": host["Memory"],
        "nano_cpus": host["NanoCpus"],
        "pids_limit": host["PidsLimit"],
        "network_mode": host["NetworkMode"],
        "mounts": container["Mounts"],
        "pid1": proc,
    }


def wait_health(commands, container_id, expected, timeout=20):
    deadline = time.monotonic() + timeout
    while True:
        container = inspect(commands, "container", container_id)
        state = container["State"]
        health = state.get("Health", {}).get("Status")
        require(state["Running"], f"container exited while waiting for {expected} health: {state}")
        if health == expected:
            return container
        require(time.monotonic() < deadline, f"expected {expected} health, saw {state}")
        time.sleep(0.5)


def check_http(port):
    observed = {}
    connection = http.client.HTTPConnection(HOST, port, timeout=2)
    try:
        for route, expected in RESPONSES.items():
            connection.request("GET", route)
            response = connection.getresponse()
            body = json.loads(response.read(1024))
            require(response.status == 200 and body == expected,
                    f"unexpected loopback response for {route}")
            observed[route] = {"status": response.status, "body": body}
    finally:
        connection.close()
    return observed


class TestResources:
    def __init__(self, commands):
        self.commands = commands
        self.token = uuid.uuid4().hex
        self.project = f"hardenedstack-{self.token}"
        self.tags = {
            "runtime_first": f"hardenedstack-verifier:{self.token}-runtime-1",
            "runtime_second": f"hardenedstack-verifier:{self.token}-runtime-2",
            "baseline": f"hardenedstack-verifier:{self.token}-baseline",
        }
        self.containers = {}
        self.images = []
        self.compose_started = False
        self.env = {**os.environ, "STACK_IMAGE": self.tags["runtime_first"], "STACK_PORT": "0"}

    def compose(self, *args, timeout=30):
        return docker(
            self.commands, "compose", "--project-name", self.project,
            "--file", ROOT / "compose.yaml", *args, env=self.env, timeout=timeout,
        )

    def build(self, name, target):
        tag = self.tags[name]
        existing = docker(self.commands, "image", "ls", "--filter", f"reference={tag}", "-q")
        require(not existing, f"refusing to take ownership of existing image {tag}")
        self.images.append(tag)
        return build_image(self.commands, target, tag)

    def start_compose(self):
        require(not self.compose("ps", "--all", "--quiet"),
                f"refusing to reuse existing Compose project {self.project}")
        config = json.loads(self.compose("config", "--format", "json"))
        require(set(config["services"]) == {"app"}, "expected only the owned app service")
        app = config["services"]["app"]
        ports = app.get("ports", [])
        require(len(ports) == 1 and ports[0]["host_ip"] == HOST
                and ports[0]["target"] == 8080 and ports[0]["protocol"] == "tcp"
                and str(ports[0].get("published") or 0) == "0",
                "runner must publish only a dynamic IPv4 loopback application port")
        require(app["image"] == self.tags["runtime_first"]
                and not any(app.get(key) for key in (
                    "build", "volumes", "volumes_from", "devices", "privileged", "pid", "ipc",
                    "uts", "network_mode", "secrets", "configs", "use_api_socket",
                )), "Compose app may use only the owned image and isolated resources")
        networks = config["networks"]
        network = networks.get("default", {})
        require(set(networks) == {"default"} and network.get("name") == f"{self.project}_default"
                and network.get("driver", "bridge") == "bridge"
                and not (network.get("external") or network.get("driver_opts")),
                "Compose network must belong to the verification project")
        self.compose_started = True
        self.compose("up", "--detach", "--no-build", "--pull", "never")
        container_id = self.compose("ps", "--quiet", "app")
        require(re.fullmatch(r"[0-9a-f]{64}", container_id), "expected one Compose app ID")
        container = inspect(self.commands, "container", container_id)
        labels = container["Config"]["Labels"]
        require(labels["com.docker.compose.project"] == self.project
                and labels["com.docker.compose.service"] == "app",
                "Compose container ownership mismatch")
        return container_id

    def start_disconnected(self, suffix, image, readonly):
        name = f"{self.project}-{suffix}"
        require(not docker(self.commands, "container", "ls", "--all", "--quiet",
                           "--filter", f"name=^/{name}$"),
                f"refusing to reuse existing container {name}")
        self.containers[name] = None
        controls = [
            "--detach", "--pull", "never", "--name", name, "--label", f"{OWNER_LABEL}={self.token}",
            "--network", "none", "--user", USER, "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true", "--memory", "64m",
            "--cpus", "0.5", "--pids-limit", str(PIDS),
        ]
        if readonly:
            controls.append("--read-only")
        container_id = docker(self.commands, "run", *controls, self.tags[image], timeout=30)
        require(re.fullmatch(r"[0-9a-f]{64}", container_id), "invalid standalone container ID")
        self.containers[name] = container_id
        return container_id

    def cleanup(self):
        operations = []
        if self.compose_started:
            operations.append(lambda: self.compose("down", "--timeout", "5"))
        for name, container in self.containers.items():
            operations.append(lambda name=name, container=container:
                              self.remove_container(name, container))
        for tag in reversed(self.images):
            operations.append(lambda tag=tag: self.remove_image(tag))
        errors = []
        for operation in operations:
            try:
                operation()
            except VerificationError as error:
                errors.append(str(error))
        return errors

    def remove_container(self, name, container):
        owned = docker(
            self.commands, "container", "ls", "--all", "--quiet", "--no-trunc",
            "--filter", f"name=^/{name}$", "--filter", f"label={OWNER_LABEL}={self.token}",
        )
        if owned:
            require(re.fullmatch(r"[0-9a-f]{64}", owned) and (container is None or owned == container),
                    f"container ownership changed for {name}")
            docker(self.commands, "container", "rm", "--force", owned)

    def remove_image(self, tag):
        if docker(self.commands, "image", "ls", "--filter", f"reference={tag}", "-q"):
            docker(self.commands, "image", "rm", tag)


def check_health_policy(container):
    billion = 1_000_000_000
    health = container["Config"]["Healthcheck"]
    require(health["Test"] == ["CMD", "/stack", "healthcheck"],
            "container healthcheck does not use /stack healthcheck")
    require((health["Interval"], health["Timeout"], health["StartPeriod"], health["Retries"])
            == (2 * billion, billion, 2 * billion, 3), "healthcheck timing mismatch")
    policy = container["HostConfig"]["RestartPolicy"]
    require(policy == {"Name": "on-failure", "MaximumRetryCount": 3},
            "container on-failure restart policy mismatch")
    require(container["Config"]["StopTimeout"] == 5, "stop grace must be five seconds")
    return {"healthcheck": health, "restart_policy": policy, "stop_timeout_seconds": 5}


def check_compose(resources, evidence):
    commands = resources.commands
    container_id = resources.start_compose()
    healthy = wait_health(commands, container_id, "healthy")
    require(healthy["Image"] == evidence["images"]["runtime_first"]["id"],
            "Compose service image does not match the verified runtime build")
    proc = container_inspection(commands, container_id)
    expect_runtime_controls(healthy, proc)
    ports = healthy["NetworkSettings"]["Ports"]
    require(set(ports) == {"8080/tcp"} and len(ports["8080/tcp"]) == 1,
            "expected one published application port")
    binding = ports["8080/tcp"][0]
    require(binding["HostIp"] == HOST and 0 < int(binding["HostPort"]) <= 65535,
            "application must bind one IPv4 loopback host port")
    port = int(binding["HostPort"])
    evidence["compose"] = {
        "container_id": container_id,
        "controls": control_evidence(healthy, proc),
        "policy": check_health_policy(healthy),
        "published_port": {"host_ip": HOST, "host_port": port, "container_port": 8080},
        "http": check_http(port),
    }

    original_process = healthy["State"]["Pid"]
    original_start = healthy["State"]["StartedAt"]
    original_restarts = healthy["RestartCount"]
    docker(commands, "container", "kill", "--signal", "SIGSTOP", container_id)
    try:
        unhealthy = wait_health(commands, container_id, "unhealthy")
        require(unhealthy["State"]["Pid"] == original_process
                and unhealthy["State"]["StartedAt"] == original_start
                and unhealthy["RestartCount"] == original_restarts,
                "health failure restarted the service")
    finally:
        docker(commands, "container", "kill", "--signal", "SIGCONT", container_id)
    recovered = wait_health(commands, container_id, "healthy")
    require(recovered["State"]["Pid"] == original_process
            and recovered["State"]["StartedAt"] == original_start
            and recovered["RestartCount"] == original_restarts,
            "health recovery did not use the original process")
    check_http(port)
    evidence["compose"]["health_transition"] = {
        "status_sequence": ["healthy", "unhealthy", "healthy"],
        "start_time_unchanged": True,
        "restart_count_unchanged": True,
        "unhealthy_failing_streak": unhealthy["State"]["Health"]["FailingStreak"],
        "recovery_http_verified": True,
    }

    resources.compose("stop", "app")
    stopped = inspect(commands, "container", container_id)["State"]
    require(stopped["Status"] == "exited" and stopped["ExitCode"] == 0
            and not stopped["OOMKilled"], "expected graceful non-OOM exit with code zero")
    resources.compose("start", "app")
    restarted = wait_health(commands, container_id, "healthy")
    require(restarted["State"]["StartedAt"] != original_start,
            "explicit Compose start did not restart the process")
    restarted_port = restarted["NetworkSettings"]["Ports"]["8080/tcp"][0]
    require(restarted_port["HostIp"] == HOST, "restarted service lost loopback binding")
    check_http(int(restarted_port["HostPort"]))
    evidence["compose"]["graceful_exit_and_restart"] = {
        "exit_code": stopped["ExitCode"], "oom_killed": stopped["OOMKilled"],
        "restart_health": "healthy", "restart_http_verified": True,
    }


def check_disconnected(resources, evidence):
    commands = resources.commands
    baseline_id = resources.start_disconnected("baseline", "baseline", readonly=True)
    baseline = wait_health(commands, baseline_id, "healthy")
    require(baseline["Image"] == evidence["images"]["baseline"]["id"],
            "baseline container does not use the verified baseline build")
    baseline_proc = container_inspection(commands, baseline_id)
    expect_runtime_controls(baseline, baseline_proc)
    require(baseline["HostConfig"]["NetworkMode"] == "none"
            and not baseline["HostConfig"]["PortBindings"],
            "baseline must be disconnected and publish no host ports")
    observed = {}
    for route, expected in RESPONSES.items():
        output = docker(commands, "exec", baseline_id, "curl", "--silent", "--show-error",
                        "--fail", "--noproxy", "*", "--max-time", "2", "--write-out",
                        "\n%{http_code}", f"http://{HOST}:8080{route}")
        body_json, status = output.rsplit("\n", maxsplit=1)
        body = json.loads(body_json)
        require(status == "200" and body == expected, f"baseline response mismatch at {route}")
        observed[route] = {"status": int(status), "body": body}
    go_version = docker(commands, "exec", baseline_id, "/usr/local/go/bin/go", "version")
    require(go_version.startswith("go version go"), "expected retained baseline Go toolchain")
    docker(commands, "exec", baseline_id, "/usr/bin/test", "-x", "/bin/sh")
    evidence["baseline_runtime"] = {
        "controls": control_evidence(baseline, baseline_proc),
        "http": observed, "go_version": go_version, "has_shell": True,
        "executable_sha256": executable_digest(commands, baseline_id),
    }

    relaxed_id = resources.start_disconnected("writable", "runtime_first", readonly=False)
    relaxed = wait_health(commands, relaxed_id, "healthy")
    require(relaxed["Image"] == evidence["images"]["runtime_first"]["id"],
            "negative control does not use the verified runtime build")
    relaxed_proc = container_inspection(commands, relaxed_id)
    require(relaxed["HostConfig"]["NetworkMode"] == "none"
            and not relaxed["HostConfig"]["PortBindings"],
            "negative fixture must be disconnected and publish no host ports")
    require(relaxed_proc["write_probe"] == "writable", "writable root negative control failed")
    violations = runtime_violations(relaxed, relaxed_proc)
    require(violations == ["read-only root filesystem", "application marker read-only"],
            f"writable root fixture did not isolate the intended rejection: {violations}")
    evidence["writable_root_negative_control"] = {
        "controls": control_evidence(relaxed, relaxed_proc),
        "rejected_by_runtime_acceptance": True, "violations": violations,
    }


def scan_image(resources, args, output, evidence):
    image_id = evidence["images"]["runtime_first"]["id"]
    scan_output = output / "scan"
    scan = {
        "status": "failed", "image_id": image_id,
        "artifact_directory": "scan", "evidence_files": {},
    }
    evidence["image_scan"] = scan
    try:
        resources.commands.run(
            sys.executable, "-B", ROOT / "scripts" / "scan_image.py",
            "--trivy", args.trivy.resolve(), "--image", resources.tags["runtime_first"],
            "--output", scan_output, timeout=320,
        )
    finally:
        for filename in SCAN_ARTIFACTS:
            path = scan_output / filename
            if path.is_file():
                with path.open("rb") as artifact:
                    scan["evidence_files"][path.relative_to(output).as_posix()] = (
                        hashlib.file_digest(artifact, "sha256").hexdigest()
                    )
    require(len(scan["evidence_files"]) == len(SCAN_ARTIFACTS),
            "scanner did not produce the complete evidence set")
    summary = json.loads((scan_output / "scan-summary.json").read_text(encoding="utf-8"))
    require(summary["image_id"] == image_id and summary["gate_passed"] is True,
            "scanner summary does not prove the severity gate for the exact image")
    scan["severity_counts"] = summary["severity_counts"]
    scan["status"] = "passed"


def verify(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    commands = Commands(output)
    resources = TestResources(commands)
    evidence = {
        "source_revision": args.revision, "status": "failed",
        "compose_project": resources.project, "failure": None,
    }
    try:
        require(commands.run("git", "rev-parse", "HEAD") == args.revision,
                "requested revision does not match the checked-out commit")
        require(not commands.run(
            "git", "status", "--porcelain=v1", "--untracked-files=all", "--ignored=matching",
            "--", *VERIFIED_SOURCE_PATHS,
        ), "build or verification inputs differ from the checked-out commit")
        context_endpoint = docker(commands, "context", "inspect", "--format",
                                  '{{(index .Endpoints "docker").Host}}')
        endpoint = context_endpoint
        if not os.environ.get("DOCKER_CONTEXT"):
            endpoint = os.environ.get("DOCKER_HOST") or context_endpoint
        require(endpoint.startswith(("unix:///", "npipe:////./pipe/")),
                "verification requires a local Docker socket")
        environment = json.loads(docker(
            commands, "info", "--format",
            '{"os":{{json .OSType}},"architecture":{{json .Architecture}},'
            '"cgroup_version":{{json .CgroupVersion}}}',
        ))
        require(environment["os"] == "linux" and environment["cgroup_version"] == "2",
                "verification requires a Linux Docker daemon using cgroup v2")
        builder = docker(commands, "buildx", "inspect")
        require(re.search(r"^Driver:\s+docker\s*$", builder, re.MULTILINE),
                "verification requires the local Docker Buildx driver")
        with (ROOT / "Dockerfile").open(encoding="utf-8") as dockerfile:
            first_line = dockerfile.readline().strip()
        evidence["tools"] = {
            "docker_info": environment,
            "docker_version": json.loads(docker(commands, "version", "--format", "{{json .}}")),
            "compose_version": docker(commands, "compose", "version", "--short"),
            "buildx_version": docker(commands, "buildx", "version"),
            "buildx_builder": builder,
            "dockerfile_frontend": first_line if first_line.startswith("# syntax=")
            else "Dockerfile frontend bundled with the recorded BuildKit version",
        }
        evidence["images"] = images = {}
        for name, target in (("runtime_first", "runtime"), ("runtime_second", "runtime"),
                             ("baseline", "baseline")):
            images[name] = resources.build(name, target)
            require(images[name]["user"] == USER
                    and images[name]["entrypoint"] == ["/stack"],
                    f"wrong image user or entrypoint for {name}")
        first_files = runtime_files(commands, resources.tags["runtime_first"])
        second_files = runtime_files(commands, resources.tags["runtime_second"])
        first = images["runtime_first"]
        second = images["runtime_second"]
        baseline = images["baseline"]
        first["files"] = first_files
        second["files"] = second_files
        require(first_files == second_files, "hardened image file inventories differ")
        require(first["rootfs_diff_ids"] == second["rootfs_diff_ids"],
                "independent hardened image rootfs diff IDs differ")
        require(first["id"] == second["id"], "independent hardened image IDs differ")
        require(0 < first["size_bytes"] < baseline["size_bytes"],
                "hardened Docker image logical size is not smaller than its baseline")
        require(len(first["rootfs_diff_ids"]) < len(baseline["rootfs_diff_ids"]),
                "hardened image does not have fewer layers than its baseline")
        evidence["image_comparison"] = {
            "size_measurement": "Docker image inspect .Size, in bytes",
            "compressed_size_measured": False, "same_runtime_id": True,
            "same_runtime_rootfs_diff_ids": True, "same_runtime_file_inventory": True,
            "runtime_layers": len(first["rootfs_diff_ids"]),
            "baseline_layers": len(baseline["rootfs_diff_ids"]),
            "build_platform": "linux/amd64", "source_date_epoch": 0,
        }
        check_compose(resources, evidence)
        check_disconnected(resources, evidence)
        sha = first_files["stack"]["sha256"]
        require(evidence["baseline_runtime"]["executable_sha256"] == sha,
                "runtime and baseline /stack executables differ")
        evidence["image_comparison"]["shared_executable_sha256"] = sha
        evidence["image_comparison"]["equivalent_http_responses"] = (
            evidence["compose"]["http"] == evidence["baseline_runtime"]["http"]
        )
        require(evidence["image_comparison"]["equivalent_http_responses"],
                "runtime and baseline HTTP responses differ")
        scan_image(resources, args, output, evidence)
        evidence["status"] = "passed"
    except (VerificationError, ValueError, OSError, KeyError, TypeError, tarfile.TarError) as error:
        evidence["failure"] = str(error)
    finally:
        cleanup_errors = resources.cleanup()
        evidence["cleanup"] = {"errors": cleanup_errors, "scoped_to_run_resources": True}
        if cleanup_errors:
            evidence["status"] = "failed"
        report = output / "runtime.json"
        report.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    if evidence["status"] != "passed":
        print(f"Runtime verification failed: {evidence['failure'] or cleanup_errors}. See {report}",
              file=sys.stderr)
        return 1
    print(f"Runtime verification passed. Evidence: {report}")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--trivy", required=True, type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.revision):
        parser.error("--revision must be a full lowercase Git commit SHA")
    return verify(args)


if __name__ == "__main__":
    sys.exit(main())
