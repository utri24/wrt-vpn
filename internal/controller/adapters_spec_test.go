package controller

import (
	"context"
	"reflect"
	"testing"

	"github.com/utri24/wrt-vpn/internal/config"
	"github.com/utri24/wrt-vpn/internal/probe"
)

func TestSpecCarriesPerTargetMaxEnd(t *testing.T) {
	cfg := &config.Config{Targets: []config.Target{
		{URL: "https://meduza.io/", MaxEnd: 400000},
		{URL: "https://novayagazeta.eu/a.png", MaxEnd: 276000, TraceHost: "www.cloudflare.com"},
	}}
	spec := ProbeAdapter{Cfg: cfg}.spec(context.Background(), "ts-nano")
	want := []probe.Target{
		{URL: "https://meduza.io/", MaxEnd: 400000},
		{URL: "https://novayagazeta.eu/a.png", MaxEnd: 276000, TraceHost: "www.cloudflare.com"},
	}
	if !reflect.DeepEqual(spec.Targets, want) {
		t.Fatalf("%+v", spec.Targets)
	}
}

func TestSpecCarriesLocalDNS(t *testing.T) {
	cfg := &config.Config{Paths: []config.Path{{Tag: "ts-exit", LocalDNS: true}, {Tag: "ts-nano"}}}
	a := ProbeAdapter{Cfg: cfg}
	if !a.spec(context.Background(), "ts-exit").LocalDNS {
		t.Fatal("ts-exit local_dns not carried")
	}
	if a.spec(context.Background(), "ts-nano").LocalDNS || a.spec(context.Background(), "nope").LocalDNS {
		t.Fatal("local_dns leaked to another path")
	}
}
