// Package conformance runs the upstream Gateway API conformance suite
// against this implementation. It has its own module so the suite's
// dependencies never reach the controller.
//
// It is built as a Linux test binary and run as a Job inside the cluster
// (see run.sh), so Gateway addresses are Service ClusterIPs it can reach.
package conformance

import (
	"testing"

	"sigs.k8s.io/gateway-api/conformance"
)

func TestConformance(t *testing.T) {
	conformance.RunConformance(t)
}
