# Packaged fixed-request replay

When a submitted persona supplies an explicit clock, the controller
records the resolved clock in the request envelope. Runs without a
literal clock still record the controller's sampled clock seed.

The packaged replay runs the contained M9 registry and integrity
program three times on each guest architecture. Each replay starts
with the same sample, literal clock and configured request. The
generated run identifier stays unique. The request fields after
removing that identifier and the guest execution projection must
match across all three runs on the same architecture.

The controller runs with an empty executable search path and the
Python environment variables removed. The receipt binds the audited
package and retains the raw request and job-control receipts for every
run. It measures elapsed time and worker peak memory. It also checks
that each worker exits successfully and the containment cleanup reports
restoration.
