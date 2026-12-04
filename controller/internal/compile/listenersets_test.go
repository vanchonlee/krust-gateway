package compile

import (
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	gwv1alpha1 "github.com/vanchonlee/pingora-gateway/controller/gen/gw/v1alpha1"
)

// listenerSet is a ListenerSet in namespace ns whose parentRef names the
// Gateway web/edge, created minutes after epoch.
func listenerSet(ns, name string, minutes int, listeners ...gwv1.Listener) *gwv1.ListenerSet {
	ls := &gwv1.ListenerSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, CreationTimestamp: metav1.NewTime(epoch.Add(time.Duration(minutes) * time.Minute))},
		Spec:       gwv1.ListenerSetSpec{ParentRef: gwv1.ParentGatewayReference{Name: "edge", Namespace: ptr(gwv1.Namespace("web"))}},
	}
	for _, l := range listeners {
		ls.Spec.Listeners = append(ls.Spec.Listeners, gwv1.ListenerEntry(l))
	}
	return ls
}

// allowingListeners is a Gateway web/edge whose allowedListeners is from.
func allowingListeners(from gwv1.FromNamespaces, listeners ...gwv1.Listener) *gwv1.Gateway {
	gw := gateway(listeners...)
	gw.Spec.AllowedListeners = &gwv1.AllowedListeners{Namespaces: &gwv1.ListenerNamespaces{
		From:     &from,
		Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"listeners": "yes"}},
	}}
	return gw
}

func fromAll(l gwv1.Listener) gwv1.Listener {
	l.AllowedRoutes = &gwv1.AllowedRoutes{Namespaces: &gwv1.RouteNamespaces{From: ptr(gwv1.NamespacesFromAll)}}
	return l
}

func lsParent(ns, name, section string) gwv1.ParentReference {
	ref := gwv1.ParentReference{Kind: ptr(gwv1.Kind("ListenerSet")), Namespace: ptr(gwv1.Namespace(ns)), Name: gwv1.ObjectName(name)}
	if section != "" {
		ref.SectionName = ptr(gwv1.SectionName(section))
	}
	return ref
}

func nn(ns, name string) types.NamespacedName { return types.NamespacedName{Namespace: ns, Name: name} }

func TestAllowedListeners(t *testing.T) {
	sets := []*gwv1.ListenerSet{
		listenerSet("web", "same", 0, httpListener("a", 80, "a.example.com")),
		listenerSet("labelled", "selected", 0, httpListener("b", 80, "b.example.com")),
		listenerSet("other", "elsewhere", 0, httpListener("c", 80, "c.example.com")),
	}
	other := listenerSet("web", "other-gateway", 0, httpListener("d", 80, "d.example.com"))
	other.Spec.ParentRef.Name = "another"
	sets = append(sets, other)
	nsLabels := map[string]map[string]string{"labelled": {"listeners": "yes"}}

	for _, c := range []struct {
		name    string
		gw      *gwv1.Gateway
		allowed []string
	}{
		{"unset", gateway(httpListener("http", 80, "")), nil},
		{"None", allowingListeners(gwv1.NamespacesFromNone, httpListener("http", 80, "")), nil},
		{"Same", allowingListeners(gwv1.NamespacesFromSame, httpListener("http", 80, "")), []string{"web/same"}},
		{"Selector", allowingListeners(gwv1.NamespacesFromSelector, httpListener("http", 80, "")), []string{"labelled/selected"}},
		{"All", allowingListeners(gwv1.NamespacesFromAll, httpListener("http", 80, "")),
			[]string{"labelled/selected", "other/elsewhere", "web/same"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := Compile(Input{Gateway: c.gw, ListenerSets: sets, NamespaceLabels: nsLabels})
			if len(out.ListenerSetStatuses) != 3 {
				t.Fatalf("statuses for %v, want the 3 ListenerSets naming the Gateway", out.ListenerSetStatuses)
			}
			var accepted []string
			for k, st := range out.ListenerSetStatuses {
				switch {
				case st.Accepted():
					accepted = append(accepted, k.String())
				case st.Rejected != gwv1.ListenerSetReasonNotAllowed || st.Listeners != nil:
					t.Errorf("%s: %+v, want NotAllowed", k, st)
				}
			}
			slices.Sort(accepted)
			if !slices.Equal(accepted, c.allowed) {
				t.Errorf("accepted %v, want %v", accepted, c.allowed)
			}
			if want := 1 + len(c.allowed); len(out.HTTPRouteTables) != want {
				t.Errorf("%d tables, want one per merged listener: %v", len(out.HTTPRouteTables), tableRoutes(out))
			}
		})
	}
}

// The upstream ListenerSetHostnameConflict and ListenerSetProtocolConflict
// cases: a listener that conflicts with one of the Gateway, or of an older
// ListenerSet, is left out alone.
func TestListenerSetConflictsFollowPrecedence(t *testing.T) {
	tcp := gwv1.Listener{Name: "tcp", Port: 80, Protocol: gwv1.TCPProtocolType}
	gw := allowingListeners(gwv1.NamespacesFromSame, httpListener("gw", 80, "gw.example.com"), httpListener("shared-gw", 80, "shared-gw.example.com"))
	sets := []*gwv1.ListenerSet{
		// Same creation time as "first": the name breaks the tie.
		listenerSet("web", "second", 0, httpListener("own-2", 80, "own-2.example.com"), httpListener("shared-ls", 80, "shared-ls.example.com"), tcp),
		listenerSet("web", "only-conflicts", 5, httpListener("shared-gw", 80, "shared-gw.example.com")),
		listenerSet("web", "first", 0, httpListener("own-1", 80, "own-1.example.com"), httpListener("shared-gw", 80, "shared-gw.example.com"),
			httpListener("shared-ls", 80, "shared-ls.example.com")),
	}
	out := Compile(Input{Gateway: gw, ListenerSets: sets})

	for _, st := range out.ListenerStatuses {
		if !st.Served {
			t.Errorf("Gateway listener %s lost to a ListenerSet: %+v", st.Name, st)
		}
	}
	want := map[types.NamespacedName]map[gwv1.SectionName]gwv1.ListenerConditionReason{
		nn("web", "first"):          {"own-1": "", "shared-gw": gwv1.ListenerReasonHostnameConflict, "shared-ls": ""},
		nn("web", "second"):         {"own-2": "", "shared-ls": gwv1.ListenerReasonHostnameConflict, "tcp": gwv1.ListenerReasonProtocolConflict},
		nn("web", "only-conflicts"): {"shared-gw": gwv1.ListenerReasonHostnameConflict},
	}
	for key, listeners := range want {
		st := out.ListenerSetStatuses[key]
		for _, l := range st.Listeners {
			reason := listeners[l.Name]
			if reason == "" {
				if !l.Served || len(l.Problems) != 0 {
					t.Errorf("%s %s: %+v, want served", key, l.Name, l)
				}
			} else if l.Served || len(l.Problems) != 1 || l.Problems[0].Reason != reason {
				t.Errorf("%s %s: %+v, want only %s", key, l.Name, l, reason)
			}
		}
		if wantAccepted := key.Name != "only-conflicts"; st.Accepted() != wantAccepted {
			t.Errorf("%s accepted = %v", key, st.Accepted())
		}
	}
	assertListeners(t, out.Listeners, []*gwv1alpha1.Listener{{Name: "80", Port: 80, Protocol: gwv1alpha1.Protocol_PROTOCOL_HTTP}})
	var hosts []string
	for _, tbl := range out.HTTPRouteTables {
		hosts = append(hosts, tbl.Hostname)
	}
	if !slices.Equal(hosts, []string{"gw.example.com", "own-1.example.com", "own-2.example.com", "shared-gw.example.com", "shared-ls.example.com"}) {
		t.Errorf("table hostnames %v", hosts)
	}
}

func TestListenerSetsNeedAnAcceptedGateway(t *testing.T) {
	gw := allowingListeners(gwv1.NamespacesFromSame, https("bad", 443, "", secret("does-not-exist")))
	out := Compile(Input{Gateway: gw, ListenerSets: []*gwv1.ListenerSet{listenerSet("web", "ls", 0, httpListener("a", 80, ""))}, Secrets: testSecrets})
	if st := out.ListenerSetStatuses[nn("web", "ls")]; st.Rejected != gwv1.ListenerSetReasonParentNotAccepted || len(out.Listeners) != 0 {
		t.Errorf("%+v, listeners %v", st, out.Listeners)
	}
}

// The upstream ListenerSetHTTPRouting, DualParentRefIndependence and
// GatewayParentSectionNameNotFound cases.
func TestRoutesAttachOnlyToTheParentTheyName(t *testing.T) {
	gw := allowingListeners(gwv1.NamespacesFromAll, fromAll(httpListener("gw-1", 80, "gw-1.example.com")), fromAll(httpListener("gw-2", 80, "gw-2.example.com")))
	sets := []*gwv1.ListenerSet{
		listenerSet("web", "ls-1", 0, fromAll(httpListener("ls-1a", 80, "ls-1a.example.com")), fromAll(httpListener("ls-1b", 80, "ls-1b.example.com"))),
		// allowedRoutes Same is the ListenerSet's namespace.
		listenerSet("team", "ls-2", 1, httpListener("ls-2a", 80, "ls-2a.example.com")),
	}
	all := httpRoute("all")
	all.Spec.ParentRefs = []gwv1.ParentReference{{Name: "edge"}, lsParent("web", "ls-1", ""), lsParent("team", "ls-2", "")}
	routes := []*gwv1.HTTPRoute{
		all,
		httpRoute("gw-only"),
		httpRoute("gw-section", parent(gwv1.ParentReference{Name: "edge", SectionName: ptr(gwv1.SectionName("gw-1"))})),
		httpRoute("ls-section-via-gw", parent(gwv1.ParentReference{Name: "edge", SectionName: ptr(gwv1.SectionName("ls-1a"))})),
		httpRoute("ls-1", parent(lsParent("web", "ls-1", ""))),
		httpRoute("ls-1a", parent(lsParent("web", "ls-1", "ls-1a"))),
		httpRoute("ls-2", inNamespace("team"), parent(lsParent("team", "ls-2", ""))),
	}
	out := Compile(Input{Gateway: gw, ListenerSets: sets, HTTPRoutes: routes,
		Services: services(service("web", "svc", corev1.ServicePort{Port: 80}), service("team", "svc", corev1.ServicePort{Port: 80}))})

	assertTables(t, out, map[string][]string{
		"80/gw-1.example.com":  {"all/0", "gw-only/0", "gw-section/0"},
		"80/gw-2.example.com":  {"all/0", "gw-only/0"},
		"80/ls-1a.example.com": {"all/0", "ls-1/0", "ls-1a/0"},
		"80/ls-1b.example.com": {"all/0", "ls-1/0"},
		"80/ls-2a.example.com": {"ls-2/0"},
	})

	allParents := out.HTTPRouteStatuses[nn("web", "all")]
	if len(allParents) != 3 || !allParents[0].Conditions[0].Status || !allParents[1].Conditions[0].Status ||
		allParents[2].Conditions[0].Reason != gwv1.RouteReasonNotAllowedByListeners {
		t.Errorf("route all: %+v", allParents)
	}
	if c := condition(out, "ls-section-via-gw", gwv1.RouteConditionAccepted); c.Reason != gwv1.RouteReasonNoMatchingParent {
		t.Errorf("a Gateway parentRef found a ListenerSet listener: %+v", c)
	}
	if ps := out.HTTPRouteStatuses[nn("team", "ls-2")]; len(ps) != 1 || !ps[0].Conditions[0].Status {
		t.Errorf("route team/ls-2: %+v", ps)
	}

	attached := map[gwv1.SectionName]int32{}
	for _, l := range out.ListenerStatuses {
		attached[l.Name] = l.AttachedRoutes
	}
	for _, st := range out.ListenerSetStatuses {
		for _, l := range st.Listeners {
			attached[l.Name] = l.AttachedRoutes
		}
	}
	want := map[gwv1.SectionName]int32{"gw-1": 3, "gw-2": 2, "ls-1a": 3, "ls-1b": 2, "ls-2a": 1}
	for name, n := range want {
		if attached[name] != n {
			t.Errorf("listener %s: attachedRoutes %d, want %d", name, attached[name], n)
		}
	}
}

func TestRouteToARejectedListenerSet(t *testing.T) {
	out := Compile(Input{
		Gateway:      gateway(httpListener("http", 80, "")),
		ListenerSets: []*gwv1.ListenerSet{listenerSet("web", "ls", 0, httpListener("a", 80, "a.example.com"))},
		HTTPRoutes:   []*gwv1.HTTPRoute{httpRoute("r", parent(lsParent("web", "ls", "")))},
		Services:     defaultServices(),
	})
	if c := condition(out, "r", gwv1.RouteConditionAccepted); c.Status || c.Reason != gwv1.RouteReasonNoMatchingParent {
		t.Errorf("accepted %+v", c)
	}
}

// The upstream ListenerSetReferenceGrant case: a ListenerSet's certificate
// in another namespace needs a grant from ListenerSets, not the Gateway's.
func TestListenerSetCertificatesNeedTheirOwnGrant(t *testing.T) {
	cert := secret("shared")
	cert.Namespace = ptr(gwv1.Namespace("certs"))
	grant := func(kind gwv1.Kind, from gwv1.Namespace) *gwv1.ReferenceGrant {
		return &gwv1.ReferenceGrant{
			ObjectMeta: metav1.ObjectMeta{Namespace: "certs", Name: string(kind)},
			Spec: gwv1.ReferenceGrantSpec{
				From: []gwv1.ReferenceGrantFrom{{Group: gwv1.GroupName, Kind: kind, Namespace: from}},
				To:   []gwv1.ReferenceGrantTo{{Kind: "Secret"}},
			},
		}
	}
	out := Compile(Input{
		Gateway: allowingListeners(gwv1.NamespacesFromAll, https("gw", 443, "gw.example.com", cert)),
		ListenerSets: []*gwv1.ListenerSet{
			listenerSet("web", "granted", 0, https("a", 443, "a.example.com", cert)),
			listenerSet("team", "not-granted", 0, https("b", 443, "b.example.com", cert)),
		},
		ReferenceGrants: []*gwv1.ReferenceGrant{grant("Gateway", "web"), grant("ListenerSet", "web")},
		Secrets:         testSecrets,
	})
	if st := out.ListenerSetStatuses[nn("web", "granted")]; !st.Accepted() {
		t.Errorf("granted: %+v", st)
	}
	st := out.ListenerSetStatuses[nn("team", "not-granted")]
	if st.Accepted() || len(st.Listeners) != 1 || !st.Listeners[0].Attachable ||
		st.Listeners[0].Problems[0].Reason != gwv1.ListenerReasonRefNotPermitted {
		t.Errorf("not granted: %+v", st)
	}
	assertListeners(t, out.Listeners, []*gwv1alpha1.Listener{
		{Name: "443", Port: 443, Protocol: gwv1alpha1.Protocol_PROTOCOL_HTTPS, CertNames: []string{"certs/shared"},
			Hostnames: []string{"a.example.com", "gw.example.com"}},
	})
}
