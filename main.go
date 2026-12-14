// Command silo-plugin-notify is a multi-destination notification_channel.v1
// plugin for Silo Server supporting ntfy, Discord webhooks, Pushover, and
// HMAC-signed JSON webhooks.
//
// Built and maintained by Liquid Monks (https://liquidmonks.com).
package main

import (
	"context"
	_ "embed"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	sdkruntime "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginsdk/runtime"
)

//go:embed manifest.json
var manifestJSON []byte

// version replaces the manifest version when set with -ldflags.
var version string

const (
	defaultNtfyServerURL = "https://ntfy.sh"
	defaultDiscordBase   = "https://discord.com"
	defaultPushoverBase  = "https://api.pushover.net"
)

type globalSettings struct {
	ntfyServerURL        string
	pushoverDefaultToken string
	webhookAllowPrivate  bool
	webhookAllowHTTP     bool
	webhookAllowedHosts  map[string]struct{}
}

type notifyServer struct {
	pluginv1.UnimplementedNotificationChannelServer

	fixedHTTP   *http.Client
	webhookHTTP *http.Client

	// Overridable in tests against httptest.Server.
	discordBaseURL  string
	pushoverBaseURL string

	mu  sync.RWMutex
	cfg globalSettings
}

func newNotifyServer() *notifyServer {
	s := &notifyServer{
		fixedHTTP:       newNoRedirectClient(nil),
		discordBaseURL:  defaultDiscordBase,
		pushoverBaseURL: defaultPushoverBase,
		cfg: globalSettings{
			ntfyServerURL: defaultNtfyServerURL,
		},
	}
	s.webhookHTTP = newNoRedirectClient(s.dialWebhookContext)
	return s
}

func newNoRedirectClient(dial func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if dial != nil {
		tr.DialContext = dial
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (s *notifyServer) settings() globalSettings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

func (s *notifyServer) configure(_ context.Context, entries []*pluginv1.ConfigEntry) error {
	next := globalSettings{
		ntfyServerURL: defaultNtfyServerURL,
	}
	for _, entry := range entries {
		fields := entry.GetValue().GetFields()
		switch entry.GetKey() {
		case "ntfy":
			if v := strings.TrimSpace(fields["server_url"].GetStringValue()); v != "" {
				next.ntfyServerURL = strings.TrimRight(v, "/")
			}
		case "pushover":
			next.pushoverDefaultToken = strings.TrimSpace(fields["default_app_token"].GetStringValue())
		case "webhook":
			next.webhookAllowPrivate = fields["allow_private_ips"].GetBoolValue()
			next.webhookAllowHTTP = fields["allow_http"].GetBoolValue()
			if raw := strings.TrimSpace(fields["allowed_hosts"].GetStringValue()); raw != "" {
				allowed := make(map[string]struct{})
				for _, part := range strings.Split(raw, ",") {
					h := strings.ToLower(strings.TrimSpace(part))
					if h != "" {
						allowed[h] = struct{}{}
					}
				}
				if len(allowed) > 0 {
					next.webhookAllowedHosts = allowed
				}
			}
		}
	}
	s.mu.Lock()
	s.cfg = next
	s.mu.Unlock()
	return nil
}

// dialWebhookContext resolves the target hostname at connect time and blocks
// private, loopback, link-local, CGNAT, multicast, and unspecified IPs unless
// the server administrator explicitly enabled allow_private_ips.
func (s *notifyServer) dialWebhookContext(ctx context.Context, network, addr string) (net.Conn, error) {
	cfg := s.settings()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses resolved for %q", host)
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !cfg.webhookAllowPrivate && isRestrictedIP(ip) {
			return nil, fmt.Errorf("refusing connection to non-public IP %s", ip)
		}
	}
	var dialer net.Dialer
	var lastErr error
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isRestrictedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return !ip.IsValid() ||
		ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() ||
		cgnatPrefix.Contains(ip)
}

func (s *notifyServer) ValidateDestination(ctx context.Context, req *pluginv1.ValidateNotificationDestinationRequest) (*pluginv1.ValidateNotificationDestinationResponse, error) {
	switch req.GetCapabilityId() {
	case "ntfy":
		return s.validateNtfy(req)
	case "discord":
		return s.validateDiscord(req)
	case "pushover":
		return s.validatePushover(req)
	case "webhook":
		return s.validateWebhook(ctx, req)
	default:
		return &pluginv1.ValidateNotificationDestinationResponse{
			Message: fmt.Sprintf("Unknown notification channel capability %q.", req.GetCapabilityId()),
		}, nil
	}
}

func (s *notifyServer) SendNotification(ctx context.Context, req *pluginv1.SendNotificationRequest) (*pluginv1.SendNotificationResponse, error) {
	switch req.GetCapabilityId() {
	case "ntfy":
		return s.sendNtfy(ctx, req)
	case "discord":
		return s.sendDiscord(ctx, req)
	case "pushover":
		return s.sendPushover(ctx, req)
	case "webhook":
		return s.sendWebhook(ctx, req)
	default:
		return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_FAILED, fmt.Sprintf("Unknown notification capability %q.", req.GetCapabilityId())), nil
	}
}

func main() {
	srv := newNotifyServer()
	sdkruntime.ServeManifestWithOptions(manifestJSON, version, sdkruntime.CapabilityServers{},
		sdkruntime.WithConfigure(srv.configure),
		sdkruntime.WithNotificationChannel(srv),
	)
}
