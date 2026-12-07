package main

// The x402 protocol version is checked on every entry point. The version inside
// the payload is required; the envelope's own copy may be omitted but must agree.
//
//	go test -race -run 'Version' -count=1 ./cmd/x402facilitator
//
// Reuses newConcSettler, concRequest and concBroadcaster.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lucidpay/lucidchain/x402/facilitator"
)

func TestVersionIsChecked(t *testing.T) {
	ctx := context.Background()

	type tc struct {
		name         string
		payloadVer   int
		envelopeVer  int
		wantAccepted bool
	}
	for _, c := range []tc{
		{"both 2", 2, 2, true},
		{"envelope omitted", 2, 0, true},
		{"payload missing", 0, 2, false},
		{"payload 0 and envelope omitted", 0, 0, false},
		{"payload v1", 1, 1, false},
		{"payload v3", 3, 3, false},
		{"payload 2 but envelope 1", 2, 1, false},
		{"payload 1 but envelope 2", 1, 2, false},
		{"payload 2 but envelope 3", 2, 3, false},
		{"negative", -2, 2, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := &concBroadcaster{}
			s := newConcSettler(b)
			req, _ := concRequest()
			req.PaymentPayload.X402Version = c.payloadVer
			req.X402Version = c.envelopeVer

			v := s.Verifier.Verify(ctx, req)
			if c.wantAccepted {
				if !v.IsValid {
					t.Fatalf("verify refused a supported version: %+v", v)
				}
				return
			}
			if v.IsValid || v.InvalidReason != facilitator.ReasonUnsupportedVersion {
				t.Fatalf("verify: want unsupported_version, got %+v", v)
			}
			if r := s.Settle(ctx, req); r.Success || r.ErrorReason != facilitator.ReasonUnsupportedVersion {
				t.Fatalf("settle: want unsupported_version, got %+v", r)
			}
			if b.calls.Load() != 0 {
				t.Fatal("an unsupported version reached the broadcaster")
			}
		})
	}
}

// A stored settlement must not be returned for a request on another version.
func TestVersionIsCheckedBeforeStoredOutcome(t *testing.T) {
	ctx := context.Background()
	s := newConcSettler(&concBroadcaster{})
	req, _ := concRequest()
	if r := s.Settle(ctx, req); !r.Success {
		t.Fatalf("first settle: %+v", r)
	}
	bad := req
	bad.PaymentPayload.X402Version = 1
	if r := s.Settle(ctx, bad); r.Success || r.ErrorReason != facilitator.ReasonUnsupportedVersion {
		t.Fatalf("stored success returned for another version: %+v", r)
	}
}

// /supported advertises exactly the version that is enforced.
func TestSupportedAdvertisesTheEnforcedVersion(t *testing.T) {
	s := newConcSettler(&concBroadcaster{})
	h := (&facilitator.Server{Verifier: s.Verifier, Settler: s}).Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/supported", nil))

	var out facilitator.SupportedResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Kinds) == 0 {
		t.Fatalf("bad /supported: %v %s", err, rec.Body.String())
	}
	for _, k := range out.Kinds {
		if k.X402Version != facilitator.X402Version {
			t.Fatalf("advertises version %d but enforces %d", k.X402Version, facilitator.X402Version)
		}
	}
}
