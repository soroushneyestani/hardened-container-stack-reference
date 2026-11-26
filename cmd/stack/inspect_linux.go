package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func inspectRuntime() (runtimeInspection, error) {
	status, err := os.ReadFile("/proc/1/status")
	if err != nil {
		return runtimeInspection{}, err
	}
	result, err := parseProcessStatus(string(status))
	if err != nil {
		return runtimeInspection{}, err
	}
	for _, entry := range []struct {
		file  string
		value *string
	}{
		{"memory.max", &result.MemoryMax},
		{"cpu.max", &result.CPUMax},
		{"pids.max", &result.PIDsMax},
	} {
		data, err := os.ReadFile("/sys/fs/cgroup/" + entry.file)
		if err != nil {
			return runtimeInspection{}, err
		}
		*entry.value = strings.TrimSpace(string(data))
		if *entry.value == "" {
			return runtimeInspection{}, fmt.Errorf("empty cgroup value: %s", entry.file)
		}
	}
	for _, path := range []string{"/var/run/docker.sock", "/run/docker.sock"} {
		if _, err := os.Lstat(path); err == nil {
			result.DockerSocket = true
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return runtimeInspection{}, err
		}
	}

	result.WriteProbe, err = probeWrite("/runtime-probe")
	return result, err
}

func parseProcessStatus(status string) (runtimeInspection, error) {
	fields := make(map[string][]string)
	for _, line := range strings.Split(status, "\n") {
		name, value, ok := strings.Cut(line, ":")
		if ok {
			fields[name] = strings.Fields(value)
		}
	}

	var result runtimeInspection
	for _, field := range []struct {
		name  string
		index int
		value *int
	}{
		{"Uid", 1, &result.UID},
		{"Gid", 1, &result.GID},
		{"NoNewPrivs", 0, &result.NoNewPrivs},
		{"Seccomp", 0, &result.Seccomp},
	} {
		values := fields[field.name]
		if len(values) <= field.index {
			return runtimeInspection{}, fmt.Errorf("missing %s in /proc/1/status", field.name)
		}
		number, err := strconv.ParseUint(values[field.index], 10, 32)
		if err != nil {
			return runtimeInspection{}, fmt.Errorf("invalid %s in /proc/1/status: %w", field.name, err)
		}
		*field.value = int(number)
	}
	for _, field := range []struct {
		name  string
		value *string
	}{
		{"CapEff", &result.CapEff},
		{"CapPrm", &result.CapPrm},
		{"CapBnd", &result.CapBnd},
	} {
		values := fields[field.name]
		if len(values) != 1 {
			return runtimeInspection{}, fmt.Errorf("missing or malformed %s in /proc/1/status", field.name)
		}
		if _, err := strconv.ParseUint(values[0], 16, 64); err != nil {
			return runtimeInspection{}, fmt.Errorf("invalid %s in /proc/1/status: %w", field.name, err)
		}
		*field.value = values[0]
	}
	return result, nil
}

func probeWrite(path string) (string, error) {
	marker, err := os.OpenFile(path, os.O_WRONLY, 0)
	if errors.Is(err, syscall.EROFS) {
		return "read-only", nil
	}
	if err != nil {
		return "", err
	}
	if err := marker.Close(); err != nil {
		return "", err
	}
	return "writable", nil
}
