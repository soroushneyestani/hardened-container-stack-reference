//go:build !linux

package main

import "errors"

func inspectRuntime() (runtimeInspection, error) {
	return runtimeInspection{}, errors.New("inspect requires Linux and cgroup v2")
}
