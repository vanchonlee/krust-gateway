package main

import "testing"

func TestProxyResourcesAndNodeSelector(t *testing.T) {
	r, err := proxyResources("2", "512Mi")
	if err != nil || r.Requests.Cpu().String() != "2" || r.Limits.Memory().String() != "512Mi" {
		t.Errorf("got %+v, %v", r, err)
	}
	if r, err := proxyResources("", ""); err != nil || r.Requests != nil || r.Limits != nil {
		t.Errorf("empty: %+v, %v", r, err)
	}
	if _, err := proxyResources("lots", ""); err == nil {
		t.Error("bad quantity accepted")
	}
	m, err := keyValues(" pool=bench , zone=b")
	if err != nil || len(m) != 2 || m["pool"] != "bench" || m["zone"] != "b" {
		t.Errorf("got %v, %v", m, err)
	}
	if _, err := keyValues("novalue"); err == nil {
		t.Error("missing = accepted")
	}
}
