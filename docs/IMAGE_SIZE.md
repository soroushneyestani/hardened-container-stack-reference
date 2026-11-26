# Image size comparison

The comparison builds the same application into two targets. The hardened scratch target contains the runtime executable and marker. The baseline retains the pinned Go builder environment and runs the same executable. A separate isolated check compares runtime behavior and configuration. Baseline tags are for local verification.

```bash
docker image inspect --format '{{join .RepoTags ","}} {{.Size}} {{json .RootFS.Layers}}' \
  hardened-container-stack:local hardened-container-stack:baseline
```

Build both targets from the same source using the [build guide](BUILD.md) and the [README's baseline recipe](../README.md#quickstart). Use the measured Docker Engine image sizes in bytes. The absolute reduction is baseline bytes minus hardened bytes. The percentage reduction is 100 times that difference divided by baseline bytes. Compare the root filesystem layer lists and the presence of build tooling to explain the measured difference.

Docker Engine image size represents the logical size reported for an image. Compressed registry transfer sizes and total on-disk storage with shared layers are different metrics. Runtime security and application throughput have their own checks. The [release evidence guide](RELEASE_EVIDENCE.md) identifies the report containing measured bytes, layers and environment.
