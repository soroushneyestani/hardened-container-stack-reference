# Compose operation

Docker Compose runs one stateless service. It has no bind mounts, named volumes, Docker socket, secret injection or elevated execution requirements. The default image is `hardened-container-stack:local` and the default host port is IPv4 loopback port 18080. The publication is for local demonstration. The process listens on port 8080 inside the container.

```bash
docker compose -p hardenedstack-demo config --quiet
docker compose -p hardenedstack-demo up -d --no-build
docker compose -p hardenedstack-demo ps
curl --fail --retry 5 --retry-connrefused http://127.0.0.1:18080/healthz
docker compose -p hardenedstack-demo exec -T app /stack inspect
docker compose -p hardenedstack-demo logs app
```

Set `STACK_IMAGE` to select a locally available image. Set `STACK_PORT` before starting the project if another local service uses port 18080. In Bash, `STACK_PORT=0 docker compose -p hardenedstack-demo up -d --no-build` lets Docker allocate the port dynamically. Read the selected endpoint with `docker compose -p hardenedstack-demo port app 8080`. For PowerShell, set `$env:STACK_PORT = '0'` before invoking Docker Compose. Use the same project name for every operation on that instance.

## Health and recovery

Docker calls `/stack healthcheck` inside the container every two seconds, with a one-second timeout, a two-second startup grace period and three retries. The check queries the service over loopback. A process that remains running but stops serving can become unhealthy and return to healthy after it recovers. The service uses `on-failure:3`, so restart attempts follow process exit with nonzero status. A graceful Compose stop sends the termination signal and allows five seconds to exit.

```bash
docker compose -p hardenedstack-demo stop app
docker compose -p hardenedstack-demo start app
docker compose -p hardenedstack-demo down
```

The final command only removes resources belonging to the named Compose project. See [runtime hardening](HARDENING.md) for the controls that can be inspected without changing the configuration. [Docker Compose services reference](https://docs.docker.com/reference/compose-file/services/)
