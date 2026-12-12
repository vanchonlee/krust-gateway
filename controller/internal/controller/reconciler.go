package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	crcontroller "sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
	gwv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"

	paramsv1 "github.com/vanchonlee/krust-gateway/controller/api/v1alpha1"
	"github.com/vanchonlee/krust-gateway/controller/internal/compile"
	"github.com/vanchonlee/krust-gateway/controller/internal/xds"
)

// Reconciler recomputes everything on any change. Compiling is fast and
// deterministic, and a single pass keeps routes that span several Gateways
// consistent. Per-Gateway incremental work can come later if needed.
type Reconciler struct {
	client.Client
	Cache          *xds.GatewayCache
	ControllerName gwv1.GatewayController
	ProxyImage     string
	// XDSAddress is how proxies reach this controller, e.g.
	// "http://krust-gateway-controller.krust-gateway-system:18000".
	XDSAddress string
	// Kinds are the Gateway API kinds the cluster serves (DetectKinds).
	Kinds Kinds
	// Leading reports whether this replica writes to the cluster: proxy
	// objects and status. Every replica compiles and serves xDS, so proxies
	// may connect to any of them; only the leader writes. nil means always.
	Leading func() bool
	// Elected, when set, is closed once this replica leads, which starts a
	// reconcile so the new leader writes what changed while it followed.
	Elected <-chan struct{}

	// ProxyReplicas is the number of proxy pods of each Gateway.
	ProxyReplicas int32
	// ProxyResources and ProxyNodeSelector go on every proxy pod.
	ProxyResources    corev1.ResourceRequirements
	ProxyNodeSelector map[string]string
	// ProxyPullSecrets name the imagePullSecrets of proxy pods, which must
	// exist in each Gateway's namespace.
	ProxyPullSecrets []string
	// XDSCA is the PEM certificate the xDS server's certificate chains to,
	// and XDSAudience the audience of the token proxies present. With XDSCA
	// nil, proxies get neither and reach the xDS server in plaintext.
	XDSCA       []byte
	XDSAudience string
	// Reach, when set, connects to a TCP address. A Gateway is first
	// reported Programmed once its proxy can be reached through its Service
	// that way (see reachable); nil skips the check.
	Reach func(ctx context.Context, address string) error
	// Published, when set, is closed after the first pass that put every
	// Gateway in Cache: from then on the cache may be served to proxies.
	Published chan struct{}
	published sync.Once
}

// SecretCache limits the manager's Secret cache to TLS Secrets, the only
// kind a listener may reference, so other Secrets are never read.
var SecretCache = cache.ByObject{Field: fields.OneTermEqualSelector("type", string(corev1.SecretTypeTLS))}

// ProxySACache limits the manager's ServiceAccount cache to the ones made
// for proxies.
var ProxySACache = cache.ByObject{Label: labels.SelectorFromSet(labels.Set{"app.kubernetes.io/name": "gw-proxy"})}

// everything is the single work item: any event recomputes all Gateways.
var everything = reconcile.Request{NamespacedName: types.NamespacedName{Name: "all"}}

// SetupWithManager watches every object that affects the output.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	all := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{everything}
	})
	// Not only on the leader: followers keep their xDS cache current.
	b := ctrl.NewControllerManagedBy(mgr).Named("gateway").
		WithOptions(crcontroller.Options{NeedLeaderElection: ptr(false)})
	for _, obj := range r.Kinds.watched() {
		b = b.Watches(obj, all)
	}
	if r.Elected != nil {
		elected := make(chan event.GenericEvent, 1)
		go func() {
			<-r.Elected
			elected <- event.GenericEvent{Object: &gwv1.GatewayClass{}}
		}()
		b = b.WatchesRawSource(source.Channel(elected, all))
	}
	return b.Complete(r)
}

// leading is whether this replica writes to the cluster.
func (r *Reconciler) leading() bool { return r.Leading == nil || r.Leading() }

// Reconcile compiles every Gateway of our classes, serves the result,
// provisions proxies and writes status.
func (r *Reconciler) Reconcile(ctx context.Context, _ reconcile.Request) (reconcile.Result, error) {
	requeue := false
	// unreached is whether a Gateway's proxy is available but cannot be
	// reached through its Service yet; nothing changes in the cluster when
	// it can, so the check is repeated on a timer.
	unreached := false
	// Decided once, so one pass either writes everything or nothing.
	lead := r.leading()
	var params parameters
	if r.Kinds.GatewayParameters {
		var list paramsv1.GatewayParametersList
		if err := r.List(ctx, &list); err != nil {
			return reconcile.Result{}, err
		}
		params = parameters{}
		for i := range list.Items {
			p := &list.Items[i]
			params[types.NamespacedName{Namespace: p.Namespace, Name: p.Name}] = p
		}
	}
	classes, err := r.acceptClasses(ctx, params, lead, &requeue)
	if err != nil {
		return reconcile.Result{}, err
	}

	var gateways gwv1.GatewayList
	var listenerSets gwv1.ListenerSetList
	var routes gwv1.HTTPRouteList
	var grpcRoutes gwv1.GRPCRouteList
	var tlsRoutes gwv1.TLSRouteList
	var tcpRoutes gwv1.TCPRouteList
	var udpRoutes gwv1.UDPRouteList
	var grants gwv1.ReferenceGrantList
	var grantsBeta gwv1beta1.ReferenceGrantList
	var services corev1.ServiceList
	var namespaces corev1.NamespaceList
	var slices discoveryv1.EndpointSliceList
	var secrets corev1.SecretList
	var policies gwv1.BackendTLSPolicyList
	var configMaps corev1.ConfigMapList
	var wafPolicies paramsv1.WAFPolicyList
	lists := []client.ObjectList{&gateways, &routes, &services, &namespaces, &slices, &secrets, &configMaps}
	if r.Kinds.BackendTLSPolicy {
		lists = append(lists, &policies)
	}
	if r.Kinds.WAFPolicy {
		lists = append(lists, &wafPolicies)
	}
	if r.Kinds.GRPCRoute {
		lists = append(lists, &grpcRoutes)
	}
	if r.Kinds.TLSRoute {
		lists = append(lists, &tlsRoutes)
	}
	if r.Kinds.ListenerSet {
		lists = append(lists, &listenerSets)
	}
	if r.Kinds.TCPRoute {
		lists = append(lists, &tcpRoutes)
	}
	if r.Kinds.UDPRoute {
		lists = append(lists, &udpRoutes)
	}
	switch r.Kinds.ReferenceGrant {
	case "v1":
		lists = append(lists, &grants)
	case "v1beta1":
		lists = append(lists, &grantsBeta)
	}
	for _, l := range lists {
		if err := r.List(ctx, l); err != nil {
			return reconcile.Result{}, err
		}
	}
	// v1beta1 ReferenceGrant is the v1 type under another version.
	for _, g := range grantsBeta.Items {
		grants.Items = append(grants.Items, gwv1.ReferenceGrant(g))
	}

	in := compile.Input{
		Services:        map[types.NamespacedName]*corev1.Service{},
		NamespaceLabels: map[string]map[string]string{},
		Secrets:         map[types.NamespacedName]*corev1.Secret{},
		ConfigMaps:      map[types.NamespacedName]*corev1.ConfigMap{},
	}
	for i := range policies.Items {
		in.BackendTLSPolicies = append(in.BackendTLSPolicies, &policies.Items[i])
	}
	for i := range wafPolicies.Items {
		in.WAFPolicies = append(in.WAFPolicies, &wafPolicies.Items[i])
	}
	for i := range configMaps.Items {
		cm := &configMaps.Items[i]
		in.ConfigMaps[types.NamespacedName{Namespace: cm.Namespace, Name: cm.Name}] = cm
	}
	// The manager caches only TLS Secrets (see SecretCache).
	for i := range secrets.Items {
		s := &secrets.Items[i]
		in.Secrets[types.NamespacedName{Namespace: s.Namespace, Name: s.Name}] = s
	}
	for i := range listenerSets.Items {
		in.ListenerSets = append(in.ListenerSets, &listenerSets.Items[i])
	}
	for i := range routes.Items {
		in.HTTPRoutes = append(in.HTTPRoutes, &routes.Items[i])
	}
	for i := range grpcRoutes.Items {
		in.GRPCRoutes = append(in.GRPCRoutes, &grpcRoutes.Items[i])
	}
	for i := range tlsRoutes.Items {
		in.TLSRoutes = append(in.TLSRoutes, &tlsRoutes.Items[i])
	}
	for i := range tcpRoutes.Items {
		in.TCPRoutes = append(in.TCPRoutes, &tcpRoutes.Items[i])
	}
	for i := range udpRoutes.Items {
		in.UDPRoutes = append(in.UDPRoutes, &udpRoutes.Items[i])
	}
	for i := range grants.Items {
		in.ReferenceGrants = append(in.ReferenceGrants, &grants.Items[i])
	}
	for i := range services.Items {
		s := &services.Items[i]
		in.Services[types.NamespacedName{Namespace: s.Namespace, Name: s.Name}] = s
	}
	for _, ns := range namespaces.Items {
		in.NamespaceLabels[ns.Name] = ns.Labels
	}
	var sliceList []*discoveryv1.EndpointSlice
	for i := range slices.Items {
		sliceList = append(sliceList, &slices.Items[i])
	}

	routeStatus := map[types.NamespacedName][]compile.ParentStatus{}
	grpcRouteStatus := map[types.NamespacedName][]compile.ParentStatus{}
	tlsRouteStatus := map[types.NamespacedName][]compile.ParentStatus{}
	tcpRouteStatus := map[types.NamespacedName][]compile.ParentStatus{}
	udpRouteStatus := map[types.NamespacedName][]compile.ParentStatus{}
	policyStatus := map[types.NamespacedName][]policyAncestor{}
	wafStatus := map[types.NamespacedName][]policyAncestor{}
	setStatus := map[types.NamespacedName]listenerSetResult{}
	var errs []error
	for i := range gateways.Items {
		gw := &gateways.Items[i]
		classParams, ok := classes[string(gw.Spec.GatewayClassName)]
		if !ok || !gw.DeletionTimestamp.IsZero() {
			continue
		}
		// A Gateway that is not accepted as a whole is not served: its
		// proxies, if any, get an empty configuration.
		plan := planAddresses(gw, services.Items)
		settings := r.defaultSettings()
		settings.apply(classParams)
		// Invalid parameters reject the Gateway, but its proxies keep their
		// last settings and keep serving its routes: a typo in a
		// parametersRef must not take the Gateway's traffic down.
		gwParams, invalidParams := gatewayParameters(gw, params)
		settings.apply(gwParams)
		if invalidParams != "" {
			invalidParams += "; the proxies keep their last settings and serve the routes"
		}
		if msg := plan.unsupported; msg != "" {
			reason := gwv1.GatewayReasonUnsupportedAddress
			if err := Publish(r.Cache, gw.Namespace+"/"+gw.Name, compile.Output{}, nil); err != nil {
				errs = append(errs, err)
			}
			if !lead {
				continue
			}
			status := *gw.Status.DeepCopy()
			rejectGateway(&status, gw, reason, msg)
			if !equality.Semantic.DeepEqual(status, gw.Status) {
				gw.Status = status
				if err := retryable(r.Status().Update(ctx, gw), &requeue); err != nil {
					errs = append(errs, fmt.Errorf("gateway %s/%s status: %w", gw.Namespace, gw.Name, err))
				}
			}
			continue
		}
		gin := in
		gin.Gateway = gw
		gin.WAF = settings.waf
		out := compile.Compile(gin)
		eps := compile.EndpointSets(out.Backends, in.Services, sliceList)
		if err := Publish(r.Cache, gw.Namespace+"/"+gw.Name, out, eps); err != nil {
			errs = append(errs, err)
			continue
		}
		for k, v := range out.HTTPRouteStatuses {
			routeStatus[k] = append(routeStatus[k], v...)
		}
		for k, v := range out.GRPCRouteStatuses {
			grpcRouteStatus[k] = append(grpcRouteStatus[k], v...)
		}
		for k, v := range out.TLSRouteStatuses {
			tlsRouteStatus[k] = append(tlsRouteStatus[k], v...)
		}
		for k, v := range out.TCPRouteStatuses {
			tcpRouteStatus[k] = append(tcpRouteStatus[k], v...)
		}
		for k, v := range out.UDPRouteStatuses {
			udpRouteStatus[k] = append(udpRouteStatus[k], v...)
		}
		for k, v := range out.PolicyStatuses {
			policyStatus[k] = append(policyStatus[k], policyAncestor{gateway: gw, conditions: v})
		}
		for k, v := range out.WAFPolicyStatuses {
			wafStatus[k] = append(wafStatus[k], policyAncestor{gateway: gw, conditions: v})
		}

		if !lead {
			continue
		}
		var dep *appsv1.Deployment
		var svc *corev1.Service
		if len(out.Listeners) > 0 && invalidParams == "" {
			dep, svc, err = r.provision(ctx, gw, out.Listeners, plan.static, settings)
			if len(plan.static) > 0 && (apierrors.IsInvalid(err) || apierrors.IsForbidden(err)) {
				// The API server refused the static addresses, e.g.
				// externalIPs denied by an admission policy.
				plan.unusable, plan.static, err = err.Error(), nil, nil
			}
			if err := retryable(err, &requeue); err != nil {
				errs = append(errs, err)
			}
		}
		ready := proxyReady(dep, svc)
		if ready && !r.reachable(ctx, gw, dep, svc) {
			ready, unreached = false, true
		}
		for k, v := range out.ListenerSetStatuses {
			setStatus[k] = listenerSetResult{status: v, ready: ready}
		}
		status := gatewayStatus(gw, out, ready, svc, r.Kinds.ListenerSet)
		applyAddresses(&status, gw, plan, ready)
		if invalidParams != "" {
			rejectGateway(&status, gw, gwv1.GatewayReasonInvalidParameters, invalidParams)
		}
		if !equality.Semantic.DeepEqual(status, gw.Status) {
			gw.Status = status
			if err := retryable(r.Status().Update(ctx, gw), &requeue); err != nil {
				errs = append(errs, fmt.Errorf("gateway %s/%s status: %w", gw.Namespace, gw.Name, err))
			}
		}
	}

	if r.Published != nil {
		r.published.Do(func() { close(r.Published) })
	}
	if !lead {
		return reconcile.Result{}, errors.Join(errs...)
	}

	for i := range listenerSets.Items {
		ls := listenerSets.Items[i].DeepCopy()
		// Only ListenerSets whose parent Gateway is ours.
		res, ok := setStatus[types.NamespacedName{Namespace: ls.Namespace, Name: ls.Name}]
		if !ok {
			continue
		}
		st := listenerSetStatus(ls, res.status, res.ready)
		if equality.Semantic.DeepEqual(st, ls.Status) {
			continue
		}
		ls.Status = st
		if err := retryable(r.Status().Update(ctx, ls), &requeue); err != nil {
			errs = append(errs, fmt.Errorf("listenerset %s/%s status: %w", ls.Namespace, ls.Name, err))
		}
	}
	for i := range routes.Items {
		rt := routes.Items[i].DeepCopy()
		if err := r.writeRouteStatus(ctx, rt, &rt.Status.RouteStatus, routeStatus, &requeue); err != nil {
			errs = append(errs, fmt.Errorf("httproute %s/%s status: %w", rt.Namespace, rt.Name, err))
		}
	}
	for i := range grpcRoutes.Items {
		rt := grpcRoutes.Items[i].DeepCopy()
		if err := r.writeRouteStatus(ctx, rt, &rt.Status.RouteStatus, grpcRouteStatus, &requeue); err != nil {
			errs = append(errs, fmt.Errorf("grpcroute %s/%s status: %w", rt.Namespace, rt.Name, err))
		}
	}
	for i := range tlsRoutes.Items {
		rt := tlsRoutes.Items[i].DeepCopy()
		if err := r.writeRouteStatus(ctx, rt, &rt.Status.RouteStatus, tlsRouteStatus, &requeue); err != nil {
			errs = append(errs, fmt.Errorf("tlsroute %s/%s status: %w", rt.Namespace, rt.Name, err))
		}
	}
	for i := range tcpRoutes.Items {
		rt := tcpRoutes.Items[i].DeepCopy()
		if err := r.writeRouteStatus(ctx, rt, &rt.Status.RouteStatus, tcpRouteStatus, &requeue); err != nil {
			errs = append(errs, fmt.Errorf("tcproute %s/%s status: %w", rt.Namespace, rt.Name, err))
		}
	}
	for i := range udpRoutes.Items {
		rt := udpRoutes.Items[i].DeepCopy()
		if err := r.writeRouteStatus(ctx, rt, &rt.Status.RouteStatus, udpRouteStatus, &requeue); err != nil {
			errs = append(errs, fmt.Errorf("udproute %s/%s status: %w", rt.Namespace, rt.Name, err))
		}
	}
	for i := range policies.Items {
		p := policies.Items[i].DeepCopy()
		ours := policyStatus[types.NamespacedName{Namespace: p.Namespace, Name: p.Name}]
		ancestors := policyAncestors(p.Status.Ancestors, ours, r.ControllerName, p.Generation)
		if equality.Semantic.DeepEqual(ancestors, p.Status.Ancestors) || (len(ancestors) == 0 && len(p.Status.Ancestors) == 0) {
			continue
		}
		p.Status.Ancestors = ancestors
		if err := retryable(r.Status().Update(ctx, p), &requeue); err != nil {
			errs = append(errs, fmt.Errorf("backendtlspolicy %s/%s status: %w", p.Namespace, p.Name, err))
		}
	}
	for i := range wafPolicies.Items {
		p := wafPolicies.Items[i].DeepCopy()
		ours := wafStatus[types.NamespacedName{Namespace: p.Namespace, Name: p.Name}]
		ancestors := policyAncestors(p.Status.Ancestors, ours, r.ControllerName, p.Generation)
		if equality.Semantic.DeepEqual(ancestors, p.Status.Ancestors) || (len(ancestors) == 0 && len(p.Status.Ancestors) == 0) {
			continue
		}
		p.Status.Ancestors = ancestors
		if err := retryable(r.Status().Update(ctx, p), &requeue); err != nil {
			errs = append(errs, fmt.Errorf("wafpolicy %s/%s status: %w", p.Namespace, p.Name, err))
		}
	}

	if err := errors.Join(errs...); err != nil {
		slog.Error("reconcile", "err", err)
		return reconcile.Result{}, err
	}
	if requeue {
		// A write lost a race with another change; its watch event may
		// already have been handled, so try again shortly.
		return reconcile.Result{RequeueAfter: 200 * time.Millisecond}, nil
	}
	if unreached {
		return reconcile.Result{RequeueAfter: reachRetry}, nil
	}
	return reconcile.Result{}, nil
}

// listenerSetResult is a ListenerSet's compiled status and whether its
// Gateway's proxy is ready.
type listenerSetResult struct {
	status compile.ListenerSetStatus
	ready  bool
}

// writeRouteStatus merges this controller's parent statuses into a route
// and writes them when they changed. st points into obj.
func (r *Reconciler) writeRouteStatus(ctx context.Context, obj client.Object, st *gwv1.RouteStatus,
	computed map[types.NamespacedName][]compile.ParentStatus, requeue *bool) error {
	ours := computed[types.NamespacedName{Namespace: obj.GetNamespace(), Name: obj.GetName()}]
	parents := routeParents(st.Parents, ours, r.ControllerName, obj.GetGeneration())
	if equality.Semantic.DeepEqual(parents, st.Parents) || (len(parents) == 0 && len(st.Parents) == 0) {
		return nil
	}
	st.Parents = parents
	return retryable(r.Status().Update(ctx, obj), requeue)
}

// retryable drops the errors a later pass resolves by itself: a conflict
// (flagged for a requeue) and an object deleted since it was read.
func retryable(err error, requeue *bool) error {
	switch {
	case err == nil, apierrors.IsNotFound(err):
		return nil
	case apierrors.IsConflict(err):
		*requeue = true
		return nil
	}
	return err
}

// acceptClasses marks our GatewayClasses Accepted, or not when their
// parametersRef is invalid, and returns the accepted ones with their
// GatewayParameters (nil without one). Gateways of a class that is not
// accepted are not handled.
func (r *Reconciler) acceptClasses(ctx context.Context, params parameters, write bool,
	requeue *bool) (map[string]*paramsv1.GatewayParametersSpec, error) {
	var list gwv1.GatewayClassList
	if err := r.List(ctx, &list); err != nil {
		return nil, err
	}
	classes := map[string]*paramsv1.GatewayParametersSpec{}
	for i := range list.Items {
		gc := &list.Items[i]
		if gc.Spec.ControllerName != r.ControllerName {
			continue
		}
		spec, invalid := classParameters(gc, params)
		st := *gc.Status.DeepCopy()
		if invalid == "" {
			classes[gc.Name] = spec
			setCondition(&st.Conditions, string(gwv1.GatewayClassConditionStatusAccepted), true, string(gwv1.GatewayClassReasonAccepted), "", gc.Generation)
		} else {
			setCondition(&st.Conditions, string(gwv1.GatewayClassConditionStatusAccepted), false, string(gwv1.GatewayClassReasonInvalidParameters), invalid, gc.Generation)
		}
		setCondition(&st.Conditions, string(gwv1.GatewayClassConditionStatusSupportedVersion), true, string(gwv1.GatewayClassReasonSupportedVersion), "", gc.Generation)
		if write && !equality.Semantic.DeepEqual(st, gc.Status) {
			gc.Status = st
			if err := retryable(r.Status().Update(ctx, gc), requeue); err != nil {
				return nil, err
			}
		}
	}
	return classes, nil
}
