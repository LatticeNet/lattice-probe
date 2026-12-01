package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"testing"

	"github.com/LatticeNet/lattice-probe/internal/spec"
)

func TestSegmentsMultiHopAttribution(t *testing.T) {
	l := sharedLab(t)
	e := newEngine(t, l)

	// 1. Working 2-hop chain (shadowsocks -> trojan) with Segments=true: both hops ok.
	hop1Map := l.Outbound("shadowsocks", "", "hop1")
	hop2Map := l.Outbound("trojan", "", "hop2")
	hop2Map["detour"] = "hop1"
	hop1, _ := json.Marshal(hop1Map)
	hop2Detoured, _ := json.Marshal(hop2Map)

	reqOK := &spec.Request{
		Outbounds: []json.RawMessage{hop1, hop2Detoured},
		Test:      "hop2",
		Targets:   []string{"lab-204"},
		Samples:   1,
		TimeoutMS: 8000,
		Segments:  true,
	}
	resOK := mustRun(t, e, reqOK)
	if resOK.Stage != spec.StageOK {
		t.Fatalf("working chain failed: stage=%s err=%s", resOK.Stage, resOK.Error)
	}
	if len(resOK.Segments) != 2 || resOK.Segments[0].Status != "ok" || resOK.Segments[1].Status != "ok" || resOK.Segments[0].Tag != "hop1" || resOK.Segments[1].Tag != "hop2" {
		t.Fatalf("expected 2 ok segments, got %+v", resOK.Segments)
	}

	// 2. Broken hop 2 (unreachable closed loopback port) behind working hop 1:
	// hop 1 must be ok, hop 2 must be failed (pinpointing hop 2 as the culprit).
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := deadLn.Addr().(*net.TCPAddr).Port
	_ = deadLn.Close()

	badHop2 := json.RawMessage(fmt.Sprintf(`{"type":"socks","tag":"hop2-dead","server":"127.0.0.1","server_port":%d,"detour":"hop1"}`, deadPort))
	reqFailHop2 := &spec.Request{
		Outbounds: []json.RawMessage{hop1, badHop2},
		Test:      "hop2-dead",
		Targets:   []string{"lab-204"},
		Samples:   1,
		TimeoutMS: 8000,
		Segments:  true,
	}
	resFail2 := mustRun(t, e, reqFailHop2)
	if resFail2.Stage == spec.StageOK {
		t.Fatalf("expected failure when hop2 port is closed")
	}
	if len(resFail2.Segments) != 2 {
		t.Fatalf("expected 2 segment entries, got %+v", resFail2.Segments)
	}
	if resFail2.Segments[0].Status != "ok" || resFail2.Segments[0].Tag != "hop1" {
		t.Fatalf("hop1 should be ok, got %+v", resFail2.Segments[0])
	}
	if resFail2.Segments[1].Status != "failed" || resFail2.Segments[1].Tag != "hop2-dead" {
		t.Fatalf("hop2 should be failed, got %+v", resFail2.Segments[1])
	}

	// 3. Broken hop 1 (closed port): hop 1 fails, hop 2 stays unknown ("not probed").
	badHop1 := json.RawMessage(fmt.Sprintf(`{"type":"socks","tag":"hop1-dead","server":"127.0.0.1","server_port":%d}`, deadPort))
	hop2OnDead := json.RawMessage(fmt.Sprintf(`{"type":"socks","tag":"hop2","server":"127.0.0.1","server_port":%d,"detour":"hop1-dead"}`, deadPort))
	reqFailHop1 := &spec.Request{
		Outbounds: []json.RawMessage{badHop1, hop2OnDead},
		Test:      "hop2",
		Targets:   []string{"lab-204"},
		Samples:   1,
		TimeoutMS: 8000,
		Segments:  true,
	}
	resFail1, err := e.Run(context.Background(), reqFailHop1)
	if err != nil {
		t.Fatalf("run hop1-dead: %v", err)
	}
	if resFail1.Stage != spec.StageServer {
		t.Fatalf("expected StageServer, got %s", resFail1.Stage)
	}
	if len(resFail1.Segments) != 2 || resFail1.Segments[0].Status != "failed" || resFail1.Segments[1].Status != "unknown" {
		t.Fatalf("expected hop1=failed hop2=unknown, got %+v", resFail1.Segments)
	}
}
