package cgroup

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// parsePopulated reads the "populated" key out of the contents of a
// cgroup.events file, e.g.:
//
//	populated 1
//	frozen 0
//
// It returns true if populated is 1, false if populated is 0. An error is
// returned if the populated key is missing or malformed.
func parsePopulated(contents []byte) (bool, error) {
	scanner := bufio.NewScanner(bytes.NewReader(contents))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 || fields[0] != "populated" {
			continue
		}
		val, err := strconv.Atoi(fields[1])
		if err != nil {
			return false, fmt.Errorf("cgroup: parsing populated value %q: %w", fields[1], err)
		}
		return val != 0, nil
	}
	if err := scanner.Err(); err != nil {
		return false, fmt.Errorf("cgroup: scanning cgroup.events: %w", err)
	}
	return false, fmt.Errorf("cgroup: no populated key found in cgroup.events contents")
}

// readPopulated reads and parses the populated field of the cgroup.events
// file at path.
func readPopulated(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("cgroup: reading %s: %w", path, err)
	}
	return parsePopulated(data)
}
