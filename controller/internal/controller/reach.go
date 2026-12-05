package controller

import (
	"context"
	"log/slog"
	"net"
	"strconv"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// reachGiveUp is how long after its proxy became available a Gateway that
// this controller cannot reach is reported Programmed anyway, in case the
// controller cannot reach cluster IPs at all (a NetworkPolicy, say).
const reachGiveUp = 30 * time.Second

// reachRetry is how soon a Gateway that could not be reached yet is
// checked again.
const reachRetry = time.Second

// DialReach connects to a TCP address and closes the connection at once:
// the default Reconciler.Reach.
func DialReach(ctx context.Context, address string) error {
	d := net.Dialer{Timeout: time.Second}
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	return conn.Close()
}

// reachable reports whether traffic sent to a Gateway's address gets to
// its proxy.
//
// An available proxy Deployment is not enough. kube-proxy (or whatever
// implements Services) programs a new Service and its endpoints a moment
// after they exist, and a client that connects in between can have its
// first packets dropped and hang until its own timeout. So before a
// Gateway is first reported Programmed, the controller connects to its
// Service's cluster IP on a TCP port, and waits until that works.
//
// Gateways already Programmed are not checked again, nor are those with
// only UDP listeners, nor those whose proxy has been available for longer
// than reachGiveUp.
func (r *Reconciler) reachable(ctx context.Context, gw *gwv1.Gateway, dep *appsv1.Deployment, svc *corev1.Service) bool {
	if r.Reach == nil || meta.IsStatusConditionTrue(gw.Status.Conditions, string(gwv1.GatewayConditionProgrammed)) {
		return true
	}
	var port int32
	for _, p := range svc.Spec.Ports {
		if p.Protocol == corev1.ProtocolTCP || p.Protocol == "" {
			port = p.Port
			break
		}
	}
	if port == 0 {
		return true
	}
	for _, c := range dep.Status.Conditions {
		if c.Type == appsv1.DeploymentAvailable && c.Status == corev1.ConditionTrue &&
			!c.LastTransitionTime.IsZero() && time.Since(c.LastTransitionTime.Time) > reachGiveUp {
			slog.Warn("cannot reach the proxy through its Service; reporting the Gateway Programmed anyway",
				"gateway", gw.Namespace+"/"+gw.Name, "service", svc.Spec.ClusterIP)
			return true
		}
	}
	address := net.JoinHostPort(svc.Spec.ClusterIP, strconv.Itoa(int(port)))
	if err := r.Reach(ctx, address); err != nil {
		slog.Debug("proxy not reachable yet", "gateway", gw.Namespace+"/"+gw.Name, "address", address, "err", err)
		return false
	}
	return true
}
