// Package runner implements the CLI-side logic behind `netjail run`, `netjail observe`,
// `netjail validate`, and `netjail ps`. cmd/netjail is a thin dispatcher over this
// package so the logic can be unit-tested without a real daemon or a real exec.
package runner
