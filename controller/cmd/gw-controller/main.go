// Command gw-controller translates Gateway API objects and serves them to
// proxies over delta xDS.
//
// By default it watches the cluster: it compiles every Gateway whose
// GatewayClass names this controller, runs a proxy Deployment and Service per
// Gateway, and writes status. With -static it instead compiles YAML files
// once and serves the result, to run a proxy without a cluster.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-logr/logr"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
	gwv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"

	paramsv1 "github.com/vanchonlee/pingora-gateway/controller/api/v1alpha1"
	"github.com/vanchonlee/pingora-gateway/controller/internal/controller"
	"github.com/vanchonlee/pingora-gateway/controller/internal/xds"
	"github.com/vanchonlee/pingora-gateway/controller/internal/xdsauth"
)

// version is set at build time (-ldflags "-X main.version=0.2.1"); "dev"
// for local builds.
var version = "dev"

// defaultProxyImage is the proxy image released with this controller.
func defaultProxyImage() string {
	if version == "dev" {
		return "pingora-gateway-proxy:dev"
	}
	return "ghcr.io/vanchonlee/pingora-gateway-proxy:" + version
}

type options struct {
	xdsListen        string
	metricsListen    string
	static           string
	controllerName   string
	proxyImage       string
	proxyPullSecrets string
	xdsAddress       string
	gatewayNS        string
	backendNS        string
	proxyCPU         string
	proxyMemory      string
	proxyNodes       string
	xdsInsecure      bool
	xdsCASecret      string
	xdsAudience      string
	namespace        string
	proxyReplicas    int
	leaderElect      bool
	leaderElectionID string
	checkReachable   bool
}

func main() {
	var o options
	flag.StringVar(&o.xdsListen, "xds-listen", ":18000", "address the delta xDS server listens on")
	flag.StringVar(&o.metricsListen, "metrics-listen", ":8080", "address serving Prometheus /metrics (reconciles, errors, work queue); 0 turns it off")
	flag.StringVar(&o.static, "static", "", "comma-separated YAML files to serve instead of watching a cluster")
	flag.StringVar(&o.controllerName, "controller-name", "github.com/vanchonlee/pingora-gateway", "spec.controllerName of the GatewayClasses this controller owns")
	flag.StringVar(&o.proxyImage, "proxy-image", defaultProxyImage(), "image of the proxy Deployments")
	flag.StringVar(&o.proxyPullSecrets, "proxy-image-pull-secrets", "", "comma-separated imagePullSecrets of proxy pods; each Secret must exist in every Gateway namespace")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.StringVar(&o.xdsAddress, "xds-address", "https://pingora-gateway-controller.pingora-gateway-system:18000", "address proxies use to reach this controller; https unless -xds-insecure")
	flag.BoolVar(&o.xdsInsecure, "xds-insecure", false, "serve xDS in plaintext without checking proxy tokens; anyone who reaches the xDS port can read every Gateway's configuration, private keys included")
	flag.StringVar(&o.xdsCASecret, "xds-ca-secret", "gw-xds-ca", "Secret in -namespace holding the CA of the xDS server certificate; created when missing")
	flag.StringVar(&o.xdsAudience, "xds-audience", "gw-xds", "audience of the ServiceAccount tokens proxies present to the xDS server")
	flag.StringVar(&o.namespace, "namespace", os.Getenv("POD_NAMESPACE"), "namespace the controller runs in, for its xDS CA Secret; default $POD_NAMESPACE")
	flag.StringVar(&o.gatewayNS, "gateway-namespaces", "", "comma-separated namespaces of the Gateways, routes and certificates to handle; empty means the whole cluster")
	flag.StringVar(&o.backendNS, "backend-namespaces", "", "with -gateway-namespaces, more namespaces whose Services routes may send to (with a ReferenceGrant)")
	flag.StringVar(&o.proxyCPU, "proxy-cpu", "", "CPU request and limit of proxy pods, e.g. 2; empty sets none")
	flag.StringVar(&o.proxyMemory, "proxy-memory", "", "memory request and limit of proxy pods, e.g. 512Mi; empty sets none")
	flag.BoolVar(&o.leaderElect, "leader-elect", true, "with several replicas, only the one holding a Lease in -namespace writes proxies and status; all serve xDS")
	flag.StringVar(&o.leaderElectionID, "leader-election-id", "pingora-gateway-controller", "name of that Lease; differs between controllers with different -controller-name in one namespace")
	flag.IntVar(&o.proxyReplicas, "proxy-replicas", 2, "proxy pods per Gateway")
	flag.BoolVar(&o.checkReachable, "check-reachable", true, "report a new Gateway Programmed only once the controller can connect to its proxy Service's cluster IP (for at most 30s after the proxy is available)")
	flag.StringVar(&o.proxyNodes, "proxy-node-selector", "", "node selector of proxy pods, as comma-separated key=value pairs")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	slog.Info("gw-controller", "version", version)

	if err := run(o); err != nil {
		slog.Error("gw-controller stopped", "err", err)
		os.Exit(1)
	}
}

func run(o options) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cache := xds.NewGatewayCache()
	lis, err := net.Listen("tcp", o.xdsListen)
	if err != nil {
		return err
	}
	// Serving starts only after every Gateway is in the cache. A proxy that
	// connects earlier waits on the open port; answered from an empty cache
	// it would take "nothing" for its configuration and drop what it has.
	serveErr := make(chan error, 1)
	newServer := func(opts ...grpc.ServerOption) (serve func()) {
		srv := xds.NewServer(ctx, cache, opts...)
		go func() {
			<-ctx.Done()
			// xDS streams never end by themselves, so GracefulStop alone
			// would wait until the pod is killed while proxies keep a stream
			// to a controller that no longer publishes. Give in-flight
			// messages a moment, then close every stream so proxies
			// reconnect to a live replica.
			done := make(chan struct{})
			go func() { srv.GracefulStop(); close(done) }()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				srv.Stop()
			}
		}()
		return func() {
			slog.Info("serving delta xDS", "addr", lis.Addr().String(), "authenticated", len(opts) > 0)
			serveErr <- srv.Serve(lis)
		}
	}

	if o.static != "" {
		w, err := loadStatic(strings.Split(o.static, ","))
		if err != nil {
			return err
		}
		if err := publishStatic(cache, w); err != nil {
			return err
		}
		// No cluster to check tokens against: static mode is for one
		// machine, and serves anyone who can reach it.
		go newServer()()
		return <-serveErr
	}

	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		return err
	}
	if err := gwv1.Install(scheme); err != nil {
		return err
	}
	if err := gwv1beta1.Install(scheme); err != nil {
		return err
	}
	if err := paramsv1.AddToScheme(scheme); err != nil {
		return err
	}
	// controller-runtime logs through slog too; without a logger it prints a
	// stack trace on first use.
	ctrl.SetLogger(logr.FromSlogHandler(slog.Default().Handler()))
	cfg := ctrl.GetConfigOrDie()
	disco, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return err
	}
	kinds, err := controller.DetectKinds(disco)
	if err != nil {
		return err
	}
	slog.Info("Gateway API kinds served", "grpcroute", kinds.GRPCRoute, "tlsroute", kinds.TLSRoute,
		"tcproute", kinds.TCPRoute, "udproute", kinds.UDPRoute, "listenerset", kinds.ListenerSet,
		"backendtlspolicy", kinds.BackendTLSPolicy, "referencegrant", kinds.ReferenceGrant)
	gatewayNS, backendNS := splitList(o.gatewayNS), splitList(o.backendNS)
	if len(gatewayNS) == 0 && len(backendNS) > 0 {
		return fmt.Errorf("-backend-namespaces needs -gateway-namespaces")
	}
	resources, err := proxyResources(o.proxyCPU, o.proxyMemory)
	if err != nil {
		return err
	}
	nodeSelector, err := keyValues(o.proxyNodes)
	if err != nil {
		return err
	}
	if o.leaderElect && o.namespace == "" {
		return fmt.Errorf("-leader-elect needs -namespace (or $POD_NAMESPACE) for its Lease")
	}
	xdsAuth, err := secureXDS(ctx, o, cfg, scheme)
	if err != nil {
		return err
	}
	serve := newServer(xdsAuth.serverOptions...)
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:  scheme,
		Metrics: metricsserver.Options{BindAddress: o.metricsListen},
		Cache:   kinds.CacheOptions(gatewayNS, backendNS),

		LeaderElection:          o.leaderElect,
		LeaderElectionID:        o.leaderElectionID,
		LeaderElectionNamespace: o.namespace,
		// A stopping leader hands over at once instead of after the lease.
		LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		return err
	}
	r := &controller.Reconciler{
		Client:         mgr.GetClient(),
		Cache:          cache,
		ControllerName: gwv1.GatewayController(o.controllerName),
		ProxyImage:     o.proxyImage,
		XDSAddress:     o.xdsAddress,
		Kinds:          kinds,

		ProxyReplicas:     int32(min(max(o.proxyReplicas, 1), 100)),
		ProxyResources:    resources,
		ProxyNodeSelector: nodeSelector,
		ProxyPullSecrets:  splitList(o.proxyPullSecrets),
		XDSCA:             xdsAuth.caPEM,
		XDSAudience:       o.xdsAudience,
		Published:         make(chan struct{}),
		Elected:           mgr.Elected(),
		Leading: func() bool {
			select {
			case <-mgr.Elected():
				return true
			default:
				return false
			}
		},
	}
	if o.checkReachable {
		r.Reach = controller.DialReach
	}
	if err := r.SetupWithManager(mgr); err != nil {
		return err
	}
	go func() {
		select {
		case <-r.Published:
			serve()
		case <-ctx.Done():
		}
	}()
	go func() {
		if err := <-serveErr; err != nil {
			slog.Error("xDS server stopped", "err", err)
			stop()
		}
	}()
	return mgr.Start(ctx)
}

// xdsSecurity is what securing the xDS server gives the rest of the
// controller. Both are empty with -xds-insecure.
type xdsSecurity struct {
	serverOptions []grpc.ServerOption
	// caPEM is handed to proxies, to check the server certificate with.
	caPEM []byte
}

// secureXDS loads (or creates) the xDS CA and returns the server's TLS
// credentials and token-checking interceptor.
func secureXDS(ctx context.Context, o options, cfg *rest.Config, scheme *runtime.Scheme) (xdsSecurity, error) {
	if o.xdsInsecure {
		if !strings.HasPrefix(o.xdsAddress, "http://") {
			return xdsSecurity{}, fmt.Errorf("-xds-insecure needs an http:// -xds-address, got %q", o.xdsAddress)
		}
		slog.Warn("xDS is served in plaintext without authentication (-xds-insecure)")
		return xdsSecurity{}, nil
	}
	serverName, err := xdsauth.ServerName(o.xdsAddress)
	if err != nil {
		return xdsSecurity{}, err
	}
	if o.namespace == "" {
		return xdsSecurity{}, errors.New("-namespace (or $POD_NAMESPACE) is needed for the xDS CA Secret")
	}
	// The manager's cached client cannot be used before it starts, and the
	// CA Secret is outside what it caches anyway.
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		return xdsSecurity{}, err
	}
	ca, err := xdsauth.LoadOrCreateCA(ctx, c, types.NamespacedName{Namespace: o.namespace, Name: o.xdsCASecret})
	if err != nil {
		return xdsSecurity{}, err
	}
	tlsConfig, err := xdsauth.ServerTLS(ca, serverName)
	if err != nil {
		return xdsSecurity{}, err
	}
	auth := &xdsauth.Authenticator{
		Reviewer:       xdsauth.TokenReviewer{Client: c, Audience: o.xdsAudience},
		ServiceAccount: controller.ProxyName,
	}
	return xdsSecurity{
		serverOptions: []grpc.ServerOption{grpc.Creds(credentials.NewTLS(tlsConfig)), grpc.StreamInterceptor(auth.Stream)},
		caPEM:         ca.PEM,
	}, nil
}

// splitList splits a comma-separated flag, dropping empty items.
func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// proxyResources sets requests equal to limits, so proxies get a fixed
// share of CPU (Guaranteed QoS when both are set).
func proxyResources(cpu, memory string) (corev1.ResourceRequirements, error) {
	list := corev1.ResourceList{}
	for name, v := range map[corev1.ResourceName]string{corev1.ResourceCPU: cpu, corev1.ResourceMemory: memory} {
		if v == "" {
			continue
		}
		q, err := resource.ParseQuantity(v)
		if err != nil {
			return corev1.ResourceRequirements{}, fmt.Errorf("proxy %s %q: %w", name, v, err)
		}
		list[name] = q
	}
	if len(list) == 0 {
		return corev1.ResourceRequirements{}, nil
	}
	return corev1.ResourceRequirements{Requests: list, Limits: list}, nil
}

// keyValues parses "a=b,c=d".
func keyValues(s string) (map[string]string, error) {
	items := splitList(s)
	if len(items) == 0 {
		return nil, nil
	}
	out := map[string]string{}
	for _, kv := range items {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("%q is not key=value", kv)
		}
		out[k] = v
	}
	return out, nil
}
