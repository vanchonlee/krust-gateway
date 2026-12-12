package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	k8stypes "k8s.io/apimachinery/pkg/types"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
	gwv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"

	paramsv1 "github.com/vanchonlee/krust-gateway/controller/api/v1alpha1"
	"github.com/vanchonlee/krust-gateway/controller/internal/compile"
	"github.com/vanchonlee/krust-gateway/controller/internal/controller"
	"github.com/vanchonlee/krust-gateway/controller/internal/xds"
)

// world is every object read from static files.
type world struct {
	gateways []*gwv1.Gateway
	in       compile.Input
	slices   []*discoveryv1.EndpointSlice
}

// loadStatic reads Kubernetes objects from multi-document YAML files.
// Objects of other kinds are skipped.
func loadStatic(paths []string) (*world, error) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, discoveryv1.AddToScheme, gwv1.Install, gwv1beta1.Install,
		paramsv1.AddToScheme} {
		if err := add(scheme); err != nil {
			return nil, err
		}
	}
	decode := serializer.NewCodecFactory(scheme).UniversalDeserializer().Decode

	w := &world{in: compile.Input{
		Services:        map[k8stypes.NamespacedName]*corev1.Service{},
		NamespaceLabels: map[string]map[string]string{},
		Secrets:         map[k8stypes.NamespacedName]*corev1.Secret{},
		ConfigMaps:      map[k8stypes.NamespacedName]*corev1.ConfigMap{},
	}}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		r := utilyaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(data)))
		for {
			doc, err := r.Read()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			if len(bytes.TrimSpace(doc)) == 0 {
				continue
			}
			obj, gvk, err := decode(doc, nil, nil)
			if err != nil {
				slog.Warn("skipping object", "file", path, "err", err)
				continue
			}
			switch o := obj.(type) {
			case *gwv1.Gateway:
				w.gateways = append(w.gateways, o)
			case *gwv1.ListenerSet:
				w.in.ListenerSets = append(w.in.ListenerSets, o)
			case *gwv1.HTTPRoute:
				w.in.HTTPRoutes = append(w.in.HTTPRoutes, o)
			case *gwv1.GRPCRoute:
				w.in.GRPCRoutes = append(w.in.GRPCRoutes, o)
			case *gwv1.TLSRoute:
				w.in.TLSRoutes = append(w.in.TLSRoutes, o)
			case *gwv1.TCPRoute:
				w.in.TCPRoutes = append(w.in.TCPRoutes, o)
			case *gwv1.UDPRoute:
				w.in.UDPRoutes = append(w.in.UDPRoutes, o)
			// Static mode has no GatewayParameters: a WAFPolicy turns the
			// WAF on for every Gateway.
			case *paramsv1.WAFPolicy:
				w.in.WAFPolicies = append(w.in.WAFPolicies, o)
				w.in.WAF = true
			case *gwv1.BackendTLSPolicy:
				w.in.BackendTLSPolicies = append(w.in.BackendTLSPolicies, o)
			case *corev1.ConfigMap:
				w.in.ConfigMaps[k8stypes.NamespacedName{Namespace: o.Namespace, Name: o.Name}] = o
			case *gwv1.ReferenceGrant:
				w.in.ReferenceGrants = append(w.in.ReferenceGrants, o)
			case *gwv1beta1.ReferenceGrant:
				// Clusters with older CRDs serve only v1beta1; same fields.
				g := gwv1.ReferenceGrant(*o)
				w.in.ReferenceGrants = append(w.in.ReferenceGrants, &g)
			case *corev1.Service:
				w.in.Services[k8stypes.NamespacedName{Namespace: o.Namespace, Name: o.Name}] = o
			case *corev1.Namespace:
				w.in.NamespaceLabels[o.Name] = o.Labels
			case *discoveryv1.EndpointSlice:
				w.slices = append(w.slices, o)
			case *corev1.Secret:
				// stringData is folded into data by the API server only.
				if o.Data == nil {
					o.Data = map[string][]byte{}
				}
				for k, v := range o.StringData {
					o.Data[k] = []byte(v)
				}
				w.in.Secrets[k8stypes.NamespacedName{Namespace: o.Namespace, Name: o.Name}] = o
			default:
				slog.Warn("skipping object", "file", path, "kind", gvk.Kind)
			}
		}
	}
	return w, nil
}

// publishStatic compiles every Gateway in w and puts the result in the cache
// under its node ID, "<namespace>/<name>".
func publishStatic(c *xds.GatewayCache, w *world) error {
	for _, gw := range w.gateways {
		in := w.in
		in.Gateway = gw
		out := compile.Compile(in)
		eps := compile.EndpointSets(out.Backends, in.Services, w.slices)

		node := gw.Namespace + "/" + gw.Name
		if err := controller.Publish(c, node, out, eps); err != nil {
			return err
		}

		logStatus(node, out)
	}
	return nil
}

func logStatus(node string, out compile.Output) {
	for _, l := range out.ListenerStatuses {
		slog.Info("listener", "gateway", node, "name", l.Name, "served", l.Served,
			"attachedRoutes", l.AttachedRoutes, "problems", l.Problems)
	}
	for ls, st := range out.ListenerSetStatuses {
		slog.Info("listenerset", "gateway", node, "name", ls.String(), "accepted", st.Accepted(), "rejected", st.Rejected)
		for _, l := range st.Listeners {
			slog.Info("listener", "gateway", node, "listenerset", ls.String(), "name", l.Name, "served", l.Served,
				"attachedRoutes", l.AttachedRoutes, "problems", l.Problems)
		}
	}
	for kind, statuses := range map[string]map[k8stypes.NamespacedName][]compile.ParentStatus{
		"HTTPRoute": out.HTTPRouteStatuses, "GRPCRoute": out.GRPCRouteStatuses, "TLSRoute": out.TLSRouteStatuses,
		"TCPRoute": out.TCPRouteStatuses, "UDPRoute": out.UDPRouteStatuses,
	} {
		for route, parents := range statuses {
			for _, p := range parents {
				for _, c := range p.Conditions {
					slog.Info("route", "gateway", node, "kind", kind, "route", route.String(), "condition", c.Type,
						"status", c.Status, "reason", c.Reason, "message", c.Message)
				}
			}
		}
	}
	for p, conds := range out.WAFPolicyStatuses {
		for _, c := range conds {
			slog.Info("wafpolicy", "gateway", node, "policy", p.String(), "condition", c.Type,
				"status", c.Status, "reason", c.Reason, "message", c.Message)
		}
	}
	slog.Info("published", "gateway", node, "listeners", len(out.Listeners),
		"httpRouteTables", len(out.HTTPRouteTables), "backends", len(out.Backends))
}
