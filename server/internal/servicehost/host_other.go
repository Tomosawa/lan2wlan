//go:build !windows

package servicehost

import "errors"

func runService(_ string, _ Serve) error {
	return errors.New("--windows-service requires Windows")
}
