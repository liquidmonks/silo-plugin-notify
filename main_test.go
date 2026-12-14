package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"github.com/Silo-Server/silo-plugin-sdk/pkg/pluginsdk/manifest"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func mustStruct(t *testing.T, m map[string]any) *structpb.Struct {
	t.Helper()
	st, err := structpb.NewStruct(m)
	if err != nil {
		t.Fatalf("NewStruct: %v", err)
	}
	return st
}

func TestManifestAndCatalogPresentation(t *testing.T) {
	m, err := manifest.Load(manifestJSON)
	if err != nil {
		t.Fatalf("manifest.Load: %v", err)
	}
	if err := manifest.ValidateCatalogPresentation(m, "https://github.com/liquidmonks/silo-plugin-notify"); err != nil {
		t.Fatalf("ValidateCatalogPresentation: %v", err)
	}
	if got := m.GetPresentation().GetPublisherName(); got != "Liquid Monks" {
		t.Fatalf("publisher_name = %q, want %q", got, "Liquid Monks")
	}
	if got := len(m.GetCapabilities()); got != 4 {
		t.Fatalf("capabilities count = %d, want 4", got)
	}
}

func TestNtfyDeliveryAndOutcomes(t *testing.T) {
	var gotTitle, gotAuth, gotID, gotPriority string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/silo-alerts":
			gotTitle = r.Header.Get("Title")
			gotAuth = r.Header.Get("Authorization")
			gotID = r.Header.Get("X-ID")
			gotPriority = r.Header.Get("Priority")
			w.WriteHeader(http.StatusOK)
		case "/revoked":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":40301,"http":403,"error":"forbidden"}`))
		case "/proxy-401":
			http.Error(w, "<html>Proxy login</html>", http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	srv := newNotifyServer()
	if err := srv.configure(context.Background(), []*pluginv1.ConfigEntry{
		{Key: "ntfy", Value: mustStruct(t, map[string]any{"server_url": ts.URL})},
	}); err != nil {
		t.Fatal(err)
	}

	valResp, err := srv.ValidateDestination(context.Background(), &pluginv1.ValidateNotificationDestinationRequest{
		CapabilityId: "ntfy",
		Config:       mustStruct(t, map[string]any{"topic": "silo-alerts", "access_token": "tk_abc", "priority": "high"}),
	})
	if err != nil || !valResp.GetValid() {
		t.Fatalf("ValidateDestination: valid=%v msg=%q err=%v", valResp.GetValid(), valResp.GetMessage(), err)
	}

	resp, err := srv.SendNotification(context.Background(), &pluginv1.SendNotificationRequest{
		CapabilityId: "ntfy",
		DeliveryKey:  "dk-123",
		Config:       mustStruct(t, map[string]any{"topic": "silo-alerts", "access_token": "tk_abc", "priority": "high"}),
		Message:      &pluginv1.NotificationMessage{Title: "Nouvel épisode\nde Severance", Body: "S2E1 is ready."},
	})
	if err != nil || resp.GetOutcome() != pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DELIVERED {
		t.Fatalf("ntfy send = %v (%q), err=%v", resp.GetOutcome(), resp.GetMessage(), err)
	}
	decodedTitle, err := new(mime.WordDecoder).DecodeHeader(gotTitle)
	if err != nil || decodedTitle != "Nouvel épisode de Severance" {
		t.Fatalf("Title = %q (%v)", decodedTitle, err)
	}
	if gotAuth != "Bearer tk_abc" || gotID != "dk-123" || gotPriority != "high" {
		t.Fatalf("headers: auth=%q id=%q prio=%q", gotAuth, gotID, gotPriority)
	}

	revoked, _ := srv.SendNotification(context.Background(), &pluginv1.SendNotificationRequest{
		CapabilityId: "ntfy",
		Config:       mustStruct(t, map[string]any{"topic": "revoked"}),
		Message:      &pluginv1.NotificationMessage{Title: "Test"},
	})
	if revoked.GetOutcome() != pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DESTINATION_INVALID {
		t.Fatalf("revoked outcome = %v, want DESTINATION_INVALID", revoked.GetOutcome())
	}

	proxyErr, _ := srv.SendNotification(context.Background(), &pluginv1.SendNotificationRequest{
		CapabilityId: "ntfy",
		Config:       mustStruct(t, map[string]any{"topic": "proxy-401"}),
		Message:      &pluginv1.NotificationMessage{Title: "Test"},
	})
	if proxyErr.GetOutcome() != pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_RETRY {
		t.Fatalf("proxy 401 outcome = %v, want RETRY", proxyErr.GetOutcome())
	}
}

func TestDiscordHostPinningAndOutcomes(t *testing.T) {
	var seenPath string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		if r.URL.Path == "/api/webhooks/123456789012345678/deleted_webhook_token_12345" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Unknown Webhook","code":10015}`))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()

	srv := newNotifyServer()
	srv.discordBaseURL = ts.URL

	// Reject non-Discord host SSRF attempt.
	badVal, _ := srv.ValidateDestination(context.Background(), &pluginv1.ValidateNotificationDestinationRequest{
		CapabilityId: "discord",
		Config:       mustStruct(t, map[string]any{"webhook_url": "https://internal.lan/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwx"}),
	})
	if badVal.GetValid() {
		t.Fatal("expected non-Discord host webhook URL to be rejected")
	}

	goodURL := "https://canary.discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwx"
	resp, err := srv.SendNotification(context.Background(), &pluginv1.SendNotificationRequest{
		CapabilityId: "discord",
		Config:       mustStruct(t, map[string]any{"webhook_url": goodURL, "username": "Silo Alerts"}),
		Message: &pluginv1.NotificationMessage{
			Title:     "Severance S02E01",
			Body:      "Now available in TV Shows.",
			Url:       "https://silo.example.com/watch/42",
			ImageUrl:  "https://image.tmdb.org/t/p/w500/poster.jpg",
			CreatedAt: timestamppb.New(time.Unix(1797200000, 0)),
		},
	})
	if err != nil || resp.GetOutcome() != pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DELIVERED {
		t.Fatalf("discord send = %v (%q), err=%v", resp.GetOutcome(), resp.GetMessage(), err)
	}
	if seenPath != "/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwx" {
		t.Fatalf("seenPath = %q", seenPath)
	}

	deletedURL := "https://discord.com/api/webhooks/123456789012345678/deleted_webhook_token_12345"
	delResp, _ := srv.SendNotification(context.Background(), &pluginv1.SendNotificationRequest{
		CapabilityId: "discord",
		Config:       mustStruct(t, map[string]any{"webhook_url": deletedURL}),
		Message:      &pluginv1.NotificationMessage{Title: "Test"},
	})
	if delResp.GetOutcome() != pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DESTINATION_INVALID {
		t.Fatalf("deleted webhook outcome = %v, want DESTINATION_INVALID", delResp.GetOutcome())
	}
}

func TestPushoverSharedTokenAndDelivery(t *testing.T) {
	var seenToken, seenUser string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		seenToken = r.FormValue("token")
		seenUser = r.FormValue("user")
		if seenUser == "uInvalidUserKey000000000000000" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"user":"invalid","errors":["user identifier is not a valid user, group, or subscribed user key"],"status":0}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":1,"request":"req-1"}`))
	}))
	defer ts.Close()

	srv := newNotifyServer()
	srv.pushoverBaseURL = ts.URL
	_ = srv.configure(context.Background(), []*pluginv1.ConfigEntry{
		{Key: "pushover", Value: mustStruct(t, map[string]any{"default_app_token": "aSharedAdminAppToken1234567890"})},
	})

	resp, err := srv.SendNotification(context.Background(), &pluginv1.SendNotificationRequest{
		CapabilityId: "pushover",
		Config:       mustStruct(t, map[string]any{"user_key": "uValidUserKey12345678901234567", "priority": 1}),
		Message:      &pluginv1.NotificationMessage{Title: "Request fulfilled", Body: "Dune (2021) is ready."},
	})
	if err != nil || resp.GetOutcome() != pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DELIVERED {
		t.Fatalf("pushover send = %v (%q), err=%v", resp.GetOutcome(), resp.GetMessage(), err)
	}
	if seenToken != "aSharedAdminAppToken1234567890" || seenUser != "uValidUserKey12345678901234567" {
		t.Fatalf("pushover form token=%q user=%q", seenToken, seenUser)
	}

	invResp, _ := srv.SendNotification(context.Background(), &pluginv1.SendNotificationRequest{
		CapabilityId: "pushover",
		Config:       mustStruct(t, map[string]any{"user_key": "uInvalidUserKey000000000000000"}),
		Message:      &pluginv1.NotificationMessage{Title: "Test"},
	})
	if invResp.GetOutcome() != pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DESTINATION_INVALID {
		t.Fatalf("invalid pushover user outcome = %v, want DESTINATION_INVALID", invResp.GetOutcome())
	}
}

func TestWebhookSSRFGuardAndHMACSignature(t *testing.T) {
	var gotSig, gotIdemp string
	var gotBody []byte
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Silo-Signature-256")
		gotIdemp = r.Header.Get("Idempotency-Key")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ts.Close()

	srv := newNotifyServer()

	// Default policy must refuse loopback and plain HTTP.
	blocked, _ := srv.ValidateDestination(context.Background(), &pluginv1.ValidateNotificationDestinationRequest{
		CapabilityId: "webhook",
		Config:       mustStruct(t, map[string]any{"url": ts.URL + "/hook"}),
	})
	if blocked.GetValid() {
		t.Fatal("expected default webhook policy to reject plain HTTP loopback URL")
	}
	blockedHTTPSLoopback, _ := srv.ValidateDestination(context.Background(), &pluginv1.ValidateNotificationDestinationRequest{
		CapabilityId: "webhook",
		Config:       mustStruct(t, map[string]any{"url": "https://127.0.0.1:8443/hook"}),
	})
	if blockedHTTPSLoopback.GetValid() {
		t.Fatal("expected default webhook policy to reject 127.0.0.1")
	}

	// Administrator explicitly permits private IPs + HTTP for local testing.
	_ = srv.configure(context.Background(), []*pluginv1.ConfigEntry{
		{Key: "webhook", Value: mustStruct(t, map[string]any{"allow_private_ips": true, "allow_http": true})},
	})

	resp, err := srv.SendNotification(context.Background(), &pluginv1.SendNotificationRequest{
		CapabilityId: "webhook",
		DeliveryKey:  "deliv-99",
		Attempt:      1,
		Config:       mustStruct(t, map[string]any{"url": ts.URL + "/hook", "signing_secret": "whsec_test_key"}),
		Message:      &pluginv1.NotificationMessage{Type: "watchlist.available", Title: "Arrival", Body: "Added to Movies."},
	})
	if err != nil || resp.GetOutcome() != pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DELIVERED {
		t.Fatalf("webhook send = %v (%q), err=%v", resp.GetOutcome(), resp.GetMessage(), err)
	}
	mac := hmac.New(sha256.New, []byte("whsec_test_key"))
	mac.Write(gotBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig || gotIdemp != "deliv-99" {
		t.Fatalf("sig=%q (want %q) idemp=%q", gotSig, wantSig, gotIdemp)
	}
	var parsed webhookEnvelope
	if err := json.Unmarshal(gotBody, &parsed); err != nil || parsed.Type != "watchlist.available" {
		t.Fatalf("webhook JSON envelope = %+v, err=%v", parsed, err)
	}
}
