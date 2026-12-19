package controller

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/utri24/wrt-vpn/internal/controller/planner"
)

func TestFinal_F8_LastGoodStore(t *testing.T) {
	d := t.TempDir()
	s := &LastGoodStore{Tmp: filepath.Join(d, "tmp", "ctl.lastgood"), Flash: filepath.Join(d, "flash", "ctl.lastgood")}
	if lg := s.Load(); lg.Tag != "" {
		t.Fatalf("%+v", lg)
	}
	t0 := time.Unix(1000, 0)
	s.Persist(planner.LastGood{Tag: "utri-ssh", At: t0})
	// same tag later: tmpfs updates, flash untouched
	fi, _ := os.Stat(s.Flash)
	s.Persist(planner.LastGood{Tag: "utri-ssh", At: t0.Add(time.Hour)})
	fi2, _ := os.Stat(s.Flash)
	if !fi.ModTime().Equal(fi2.ModTime()) || readLastGood(s.Flash).At.Equal(t0.Add(time.Hour)) {
		t.Fatal("flash rewritten for unchanged tag")
	}
	// restart: newest wins; lost tmpfs falls back to flash
	s2 := &LastGoodStore{Tmp: s.Tmp, Flash: s.Flash}
	if lg := s2.Load(); lg.Tag != "utri-ssh" || !lg.At.Equal(t0.Add(time.Hour)) {
		t.Fatalf("%+v", lg)
	}
	os.Remove(s.Tmp)
	s3 := &LastGoodStore{Tmp: s.Tmp, Flash: s.Flash}
	if lg := s3.Load(); lg.Tag != "utri-ssh" || !lg.At.Equal(t0) {
		t.Fatalf("%+v", lg)
	}
	// tag change rewrites flash; failed flash write leaves tmpfs usable
	s3.Persist(planner.LastGood{Tag: "ts-nano", At: t0.Add(2 * time.Hour)})
	if readLastGood(s3.Flash).Tag != "ts-nano" {
		t.Fatal("flash not updated on tag change")
	}
	bad := &LastGoodStore{Tmp: s.Tmp, Flash: filepath.Join(s.Tmp, "x", "f")} // parent is a file
	bad.Persist(planner.LastGood{Tag: "proxy-welcome", At: t0.Add(3 * time.Hour)})
	if (&LastGoodStore{Tmp: s.Tmp, Flash: bad.Flash}).Load().Tag != "proxy-welcome" {
		t.Fatal("tmpfs record lost after failed flash write")
	}
}
