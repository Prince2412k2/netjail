// Package api is the frozen contract seam between every NetJail component.
//
// It contains types, enums, and interfaces ONLY — no logic, no non-stdlib imports.
// The CLI, the daemon, and each internal subsystem import this package and code
// against its interfaces, which is what lets the subsystems be built independently.
//
// If a subsystem needs a field or method that is not here, that is a lead decision:
// flag it, update this package, and let every dependent re-pull. Do not fork the seam
// by adding logic here or by defining parallel copies of these types elsewhere.
package api
