package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"google.golang.org/protobuf/types/known/structpb"
)

var (
	ntfyTopicPattern      = regexp.MustCompile(`^[-_A-Za-z0-9]{1,64}$`)
	ntfyPriorities        = map[string]bool{"": true, "min": true, "low": true, "default": true, "high": true, "urgent": true}
	discordIDPattern      = regexp.MustCompile(`^[0-9]{15,24}$`)
	discordTokenPattern   = regexp.MustCompile(`^[-_A-Za-z0-9]{20,200}$`)
	pushoverKeyPattern    = regexp.MustCompile(`^[A-Za-z0-9]{30}$`)
	pushoverDevicePattern = regexp.MustCompile(`^[-_A-Za-z0-9]{0,25}$`)
)

func outcome(o pluginv1.NotificationSendOutcome, message string) *pluginv1.SendNotificationResponse {
	return &pluginv1.SendNotificationResponse{Outcome: o, Message: message}
}

func retryOutcome(message string, retryAfter int) *pluginv1.SendNotificationResponse {
	resp := outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_RETRY, message)
	if retryAfter > 0 {
		resp.RetryAfterSeconds = int32(min(retryAfter, math.MaxInt32))
	}
	return resp
}

func parseRetryAfterHeader(h http.Header) int {
	if seconds, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After"))); err == nil && seconds > 0 {
		return seconds
	}
	return 0
}

func validHeaderToken(token string) bool {
	return !strings.ContainsFunc(token, func(r rune) bool { return r < 0x20 || r > 0x7e })
}

func validHTTPURL(raw string, allowHTTP bool) (*url.URL, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil {
		return nil, false
	}
	if u.Scheme != "https" && !(allowHTTP && u.Scheme == "http") {
		return nil, false
	}
	return u, true
}

func mimeHeaderValue(text string) string {
	text = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, text)
	return mime.BEncoding.Encode("utf-8", strings.TrimSpace(text))
}

func fieldInt(fields map[string]*structpb.Value, key string, def int) (int, bool) {
	v, ok := fields[key]
	if !ok || v == nil {
		return def, true
	}
	if _, isNull := v.GetKind().(*structpb.Value_NullValue); isNull {
		return def, true
	}
	num, isNum := v.GetKind().(*structpb.Value_NumberValue)
	if !isNum {
		return 0, false
	}
	if math.Trunc(num.NumberValue) != num.NumberValue {
		return 0, false
	}
	return int(num.NumberValue), true
}

// ---- 1. ntfy ----

func (s *notifyServer) validateNtfy(req *pluginv1.ValidateNotificationDestinationRequest) (*pluginv1.ValidateNotificationDestinationResponse, error) {
	fields := req.GetConfig().GetFields()
	topic := fields["topic"].GetStringValue()
	if !ntfyTopicPattern.MatchString(topic) {
		return &pluginv1.ValidateNotificationDestinationResponse{
			Message: "The topic must be 1 to 64 letters, digits, hyphens, or underscores.",
		}, nil
	}
	if !validHeaderToken(fields["access_token"].GetStringValue()) {
		return &pluginv1.ValidateNotificationDestinationResponse{
			Message: "The access token can only contain printable ASCII characters.",
		}, nil
	}
	priority := fields["priority"].GetStringValue()
	if !ntfyPriorities[priority] {
		return &pluginv1.ValidateNotificationDestinationResponse{
			Message: "Priority must be min, low, default, high, or urgent.",
		}, nil
	}
	if _, ok := validHTTPURL(s.settings().ntfyServerURL, true); !ok {
		return &pluginv1.ValidateNotificationDestinationResponse{
			Message: "The administrator's ntfy server URL isn't valid. Ask them to fix it in the plugin's settings.",
		}, nil
	}
	return &pluginv1.ValidateNotificationDestinationResponse{Valid: true}, nil
}

func (s *notifyServer) sendNtfy(ctx context.Context, req *pluginv1.SendNotificationRequest) (*pluginv1.SendNotificationResponse, error) {
	fields := req.GetConfig().GetFields()
	topic := fields["topic"].GetStringValue()
	token := fields["access_token"].GetStringValue()
	priority := fields["priority"].GetStringValue()
	if !ntfyTopicPattern.MatchString(topic) || !validHeaderToken(token) || !ntfyPriorities[priority] {
		return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DESTINATION_INVALID, "The topic, priority, or access token isn't valid."), nil
	}
	cfg := s.settings()
	if _, ok := validHTTPURL(cfg.ntfyServerURL, true); !ok {
		return retryOutcome("The administrator's ntfy server URL isn't valid.", 0), nil
	}

	msg := req.GetMessage()
	body := msg.GetBody()
	if body == "" {
		body = msg.GetTitle()
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.ntfyServerURL+"/"+topic, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	if msg.GetTitle() != "" {
		httpReq.Header.Set("Title", mimeHeaderValue(msg.GetTitle()))
	}
	if msg.GetUrl() != "" {
		httpReq.Header.Set("Click", mimeHeaderValue(msg.GetUrl()))
	}
	if msg.GetImageUrl() != "" {
		httpReq.Header.Set("Attach", mimeHeaderValue(msg.GetImageUrl()))
	}
	if priority != "" && priority != "default" {
		httpReq.Header.Set("Priority", priority)
	}
	if req.GetDeliveryKey() != "" && validHeaderToken(req.GetDeliveryKey()) {
		httpReq.Header.Set("X-ID", req.GetDeliveryKey())
	}
	if token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := s.fixedHTTP.Do(httpReq)
	if err != nil {
		return retryOutcome("Couldn't reach the ntfy server.", 0), nil
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))

	switch {
	case resp.StatusCode < 300:
		return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DELIVERED, ""), nil
	case resp.StatusCode < 400:
		return retryOutcome(fmt.Sprintf("The ntfy server redirected the message (%d).", resp.StatusCode), 0), nil
	case refusedByNtfy(resp.StatusCode, respBody):
		return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DESTINATION_INVALID, "ntfy refused the access token for this topic."), nil
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return retryOutcome(fmt.Sprintf("The ntfy server answered %d.", resp.StatusCode), 0), nil
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return retryOutcome(fmt.Sprintf("ntfy answered %d.", resp.StatusCode), parseRetryAfterHeader(resp.Header)), nil
	default:
		return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_FAILED, fmt.Sprintf("ntfy answered %d.", resp.StatusCode)), nil
	}
}

func refusedByNtfy(status int, body []byte) bool {
	if status != http.StatusUnauthorized && status != http.StatusForbidden {
		return false
	}
	var ntfyErr struct {
		Code int `json:"code"`
		HTTP int `json:"http"`
	}
	return json.Unmarshal(body, &ntfyErr) == nil && ntfyErr.HTTP == status && ntfyErr.Code/100 == status
}

// ---- 2. Discord Webhook ----

// parseDiscordWebhook extracts only the snowflake ID and token from a genuine
// Discord webhook URL so outbound requests are always pinned to Discord's API
// rather than an arbitrary user-supplied host.
func parseDiscordWebhook(raw string) (id, token string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.User != nil {
		return "", "", false
	}
	switch strings.ToLower(u.Hostname()) {
	case "discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com", "ptb.discordapp.com", "canary.discordapp.com":
	default:
		return "", "", false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	// Accepts /api/webhooks/{id}/{token} or /api/v10/webhooks/{id}/{token}.
	if len(parts) == 4 && parts[0] == "api" && parts[1] == "webhooks" {
		id, token = parts[2], parts[3]
	} else if len(parts) == 5 && parts[0] == "api" && strings.HasPrefix(parts[1], "v") && parts[2] == "webhooks" {
		id, token = parts[3], parts[4]
	} else {
		return "", "", false
	}
	if !discordIDPattern.MatchString(id) || !discordTokenPattern.MatchString(token) {
		return "", "", false
	}
	return id, token, true
}

func (s *notifyServer) validateDiscord(req *pluginv1.ValidateNotificationDestinationRequest) (*pluginv1.ValidateNotificationDestinationResponse, error) {
	fields := req.GetConfig().GetFields()
	if _, _, ok := parseDiscordWebhook(fields["webhook_url"].GetStringValue()); !ok {
		return &pluginv1.ValidateNotificationDestinationResponse{
			Message: "Enter a Discord webhook URL in the form https://discord.com/api/webhooks/<id>/<token>.",
		}, nil
	}
	if len([]rune(fields["username"].GetStringValue())) > 80 {
		return &pluginv1.ValidateNotificationDestinationResponse{
			Message: "Display name must be 80 characters or fewer.",
		}, nil
	}
	return &pluginv1.ValidateNotificationDestinationResponse{Valid: true}, nil
}

type discordPayload struct {
	Username string         `json:"username,omitempty"`
	Content  string         `json:"content,omitempty"`
	Embeds   []discordEmbed `json:"embeds,omitempty"`
}

type discordEmbed struct {
	Title       string                 `json:"title,omitempty"`
	Description string                 `json:"description,omitempty"`
	URL         string                 `json:"url,omitempty"`
	Timestamp   string                 `json:"timestamp,omitempty"`
	Thumbnail   *discordEmbedThumbnail `json:"thumbnail,omitempty"`
}

type discordEmbedThumbnail struct {
	URL string `json:"url"`
}

func (s *notifyServer) sendDiscord(ctx context.Context, req *pluginv1.SendNotificationRequest) (*pluginv1.SendNotificationResponse, error) {
	fields := req.GetConfig().GetFields()
	id, token, ok := parseDiscordWebhook(fields["webhook_url"].GetStringValue())
	if !ok {
		return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DESTINATION_INVALID, "The Discord webhook URL isn't valid."), nil
	}
	msg := req.GetMessage()
	embed := discordEmbed{
		Title:       msg.GetTitle(),
		Description: msg.GetBody(),
		URL:         msg.GetUrl(),
	}
	if ts := msg.GetCreatedAt(); ts != nil && ts.IsValid() {
		embed.Timestamp = ts.AsTime().UTC().Format(time.RFC3339)
	}
	if img := strings.TrimSpace(msg.GetImageUrl()); strings.HasPrefix(img, "https://") {
		embed.Thumbnail = &discordEmbedThumbnail{URL: img}
	}
	payload := discordPayload{
		Username: strings.TrimSpace(fields["username"].GetStringValue()),
		Embeds:   []discordEmbed{embed},
	}
	if embed.Title == "" && embed.Description == "" {
		payload.Embeds = nil
		payload.Content = "Silo notification"
	}

	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	endpoint := strings.TrimRight(s.discordBaseURL, "/") + "/api/webhooks/" + id + "/" + token
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawJSON))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := s.fixedHTTP.Do(httpReq)
	if err != nil {
		return retryOutcome("Couldn't reach Discord.", 0), nil
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DELIVERED, ""), nil
	case resp.StatusCode < 400:
		return retryOutcome(fmt.Sprintf("Discord redirected the webhook (%d).", resp.StatusCode), 0), nil
	case refusedByDiscord(resp.StatusCode, respBody):
		return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DESTINATION_INVALID, "Discord reported that this webhook was deleted or its token is invalid."), nil
	case resp.StatusCode == http.StatusTooManyRequests:
		wait := parseRetryAfterHeader(resp.Header)
		if wait == 0 {
			var rl struct {
				RetryAfter float64 `json:"retry_after"`
			}
			if json.Unmarshal(respBody, &rl) == nil && rl.RetryAfter > 0 {
				wait = int(math.Ceil(rl.RetryAfter))
			}
		}
		return retryOutcome("Discord rate-limited the webhook.", wait), nil
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return retryOutcome(fmt.Sprintf("Discord answered %d.", resp.StatusCode), parseRetryAfterHeader(resp.Header)), nil
	default:
		return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_FAILED, fmt.Sprintf("Discord rejected the message (%d).", resp.StatusCode)), nil
	}
}

// refusedByDiscord matches Discord API error codes 10015 (Unknown Webhook) and
// 50027 (Invalid Webhook Token) so proxy errors never disable a valid webhook.
func refusedByDiscord(status int, body []byte) bool {
	if status != http.StatusNotFound && status != http.StatusUnauthorized {
		return false
	}
	var discordErr struct {
		Code int `json:"code"`
	}
	if json.Unmarshal(body, &discordErr) != nil {
		return false
	}
	return discordErr.Code == 10015 || discordErr.Code == 50027
}

// ---- 3. Pushover ----

func (s *notifyServer) resolvePushoverAppToken(fields map[string]*structpb.Value) string {
	if tok := strings.TrimSpace(fields["app_token"].GetStringValue()); tok != "" {
		return tok
	}
	return s.settings().pushoverDefaultToken
}

func (s *notifyServer) validatePushover(req *pluginv1.ValidateNotificationDestinationRequest) (*pluginv1.ValidateNotificationDestinationResponse, error) {
	fields := req.GetConfig().GetFields()
	if !pushoverKeyPattern.MatchString(fields["user_key"].GetStringValue()) {
		return &pluginv1.ValidateNotificationDestinationResponse{
			Message: "User key must be 30 letters or digits.",
		}, nil
	}
	tok := s.resolvePushoverAppToken(fields)
	if tok == "" {
		return &pluginv1.ValidateNotificationDestinationResponse{
			Message: "Enter a 30-character Pushover Application API token (no shared administrator token is configured).",
		}, nil
	}
	if !pushoverKeyPattern.MatchString(tok) {
		return &pluginv1.ValidateNotificationDestinationResponse{
			Message: "The Pushover Application API token must be 30 letters or digits.",
		}, nil
	}
	if !pushoverDevicePattern.MatchString(fields["device"].GetStringValue()) {
		return &pluginv1.ValidateNotificationDestinationResponse{
			Message: "Device name can only contain up to 25 letters, digits, hyphens, or underscores.",
		}, nil
	}
	prio, ok := fieldInt(fields, "priority", 0)
	if !ok || prio < -2 || prio > 1 {
		return &pluginv1.ValidateNotificationDestinationResponse{
			Message: "Priority must be -2, -1, 0, or 1.",
		}, nil
	}
	return &pluginv1.ValidateNotificationDestinationResponse{Valid: true}, nil
}

func (s *notifyServer) sendPushover(ctx context.Context, req *pluginv1.SendNotificationRequest) (*pluginv1.SendNotificationResponse, error) {
	fields := req.GetConfig().GetFields()
	userKey := fields["user_key"].GetStringValue()
	appToken := s.resolvePushoverAppToken(fields)
	device := fields["device"].GetStringValue()
	prio, prioOK := fieldInt(fields, "priority", 0)
	if !pushoverKeyPattern.MatchString(userKey) || !pushoverKeyPattern.MatchString(appToken) || !pushoverDevicePattern.MatchString(device) || !prioOK || prio < -2 || prio > 1 {
		return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DESTINATION_INVALID, "The Pushover user key, application token, device, or priority isn't valid."), nil
	}

	msg := req.GetMessage()
	body := strings.TrimSpace(msg.GetBody())
	if body == "" {
		body = strings.TrimSpace(msg.GetTitle())
	}
	if body == "" {
		body = "Silo notification"
	}

	form := url.Values{}
	form.Set("token", appToken)
	form.Set("user", userKey)
	form.Set("message", body)
	if msg.GetTitle() != "" {
		form.Set("title", msg.GetTitle())
	}
	if msg.GetUrl() != "" {
		form.Set("url", msg.GetUrl())
	}
	if device != "" {
		form.Set("device", device)
	}
	form.Set("priority", strconv.Itoa(prio))
	if ts := msg.GetCreatedAt(); ts != nil && ts.IsValid() {
		form.Set("timestamp", strconv.FormatInt(ts.AsTime().Unix(), 10))
	}

	endpoint := strings.TrimRight(s.pushoverBaseURL, "/") + "/1/messages.json"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := s.fixedHTTP.Do(httpReq)
	if err != nil {
		return retryOutcome("Couldn't reach Pushover.", 0), nil
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DELIVERED, ""), nil
	case resp.StatusCode < 400:
		return retryOutcome(fmt.Sprintf("Pushover redirected the message (%d).", resp.StatusCode), 0), nil
	case refusedByPushover(resp.StatusCode, respBody):
		return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DESTINATION_INVALID, "Pushover rejected the user key, device, or application token."), nil
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return retryOutcome(fmt.Sprintf("Pushover answered %d.", resp.StatusCode), parseRetryAfterHeader(resp.Header)), nil
	default:
		return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_FAILED, fmt.Sprintf("Pushover answered %d.", resp.StatusCode)), nil
	}
}

func refusedByPushover(status int, body []byte) bool {
	if status < 400 || status >= 500 || status == http.StatusTooManyRequests {
		return false
	}
	var poErr struct {
		Status int      `json:"status"`
		User   string   `json:"user"`
		Token  string   `json:"token"`
		Device string   `json:"device"`
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(body, &poErr) != nil || poErr.Status != 0 {
		return false
	}
	if strings.Contains(poErr.User, "invalid") || strings.Contains(poErr.Token, "invalid") || strings.Contains(poErr.Device, "invalid") {
		return true
	}
	for _, e := range poErr.Errors {
		lower := strings.ToLower(e)
		if strings.Contains(lower, "user identifier is not a valid") ||
			strings.Contains(lower, "application token is invalid") ||
			strings.Contains(lower, "cannot send to this device") {
			return true
		}
	}
	return false
}

// ---- 4. Signed JSON Webhook ----

func (s *notifyServer) checkWebhookURL(_ context.Context, raw string) (*url.URL, string) {
	cfg := s.settings()
	u, ok := validHTTPURL(raw, cfg.webhookAllowHTTP)
	if !ok {
		if cfg.webhookAllowHTTP {
			return nil, "Enter a valid http:// or https:// webhook URL without embedded credentials."
		}
		return nil, "Enter a valid https:// webhook URL without embedded credentials."
	}
	host := strings.ToLower(u.Hostname())
	if len(cfg.webhookAllowedHosts) > 0 {
		if _, allowed := cfg.webhookAllowedHosts[host]; !allowed {
			return nil, "That webhook hostname isn't on the administrator's allowed list."
		}
	}
	if !cfg.webhookAllowPrivate {
		if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
			return nil, "Webhooks to localhost and private network addresses are disabled by the administrator."
		}
		if ip, err := netip.ParseAddr(host); err == nil && isRestrictedIP(ip) {
			return nil, "Webhooks to private, loopback, and link-local IP addresses are disabled by the administrator."
		}
	}
	return u, ""
}

func (s *notifyServer) validateWebhook(ctx context.Context, req *pluginv1.ValidateNotificationDestinationRequest) (*pluginv1.ValidateNotificationDestinationResponse, error) {
	fields := req.GetConfig().GetFields()
	if _, errMsg := s.checkWebhookURL(ctx, fields["url"].GetStringValue()); errMsg != "" {
		return &pluginv1.ValidateNotificationDestinationResponse{Message: errMsg}, nil
	}
	if !validHeaderToken(fields["bearer_token"].GetStringValue()) {
		return &pluginv1.ValidateNotificationDestinationResponse{
			Message: "The Bearer token can only contain printable ASCII characters.",
		}, nil
	}
	return &pluginv1.ValidateNotificationDestinationResponse{Valid: true}, nil
}

type webhookEnvelope struct {
	DeliveryKey string         `json:"delivery_key"`
	Attempt     int32          `json:"attempt"`
	Test        bool           `json:"test"`
	Type        string         `json:"type"`
	Title       string         `json:"title"`
	Body        string         `json:"body"`
	URL         string         `json:"url,omitempty"`
	ImageURL    string         `json:"image_url,omitempty"`
	CreatedAt   string         `json:"created_at,omitempty"`
	Details     map[string]any `json:"details,omitempty"`
}

func (s *notifyServer) sendWebhook(ctx context.Context, req *pluginv1.SendNotificationRequest) (*pluginv1.SendNotificationResponse, error) {
	fields := req.GetConfig().GetFields()
	u, errMsg := s.checkWebhookURL(ctx, fields["url"].GetStringValue())
	if errMsg != "" {
		return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DESTINATION_INVALID, errMsg), nil
	}
	bearer := fields["bearer_token"].GetStringValue()
	if !validHeaderToken(bearer) {
		return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DESTINATION_INVALID, "The Bearer token isn't valid."), nil
	}

	msg := req.GetMessage()
	env := webhookEnvelope{
		DeliveryKey: req.GetDeliveryKey(),
		Attempt:     req.GetAttempt(),
		Test:        req.GetTest(),
		Type:        msg.GetType(),
		Title:       msg.GetTitle(),
		Body:        msg.GetBody(),
		URL:         msg.GetUrl(),
		ImageURL:    msg.GetImageUrl(),
	}
	if ts := msg.GetCreatedAt(); ts != nil && ts.IsValid() {
		env.CreatedAt = ts.AsTime().UTC().Format(time.RFC3339)
	}
	if d := msg.GetDetails(); d != nil && len(d.GetFields()) > 0 {
		env.Details = d.AsMap()
	}

	payload, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "silo-plugin-notify/0.1")
	if req.GetDeliveryKey() != "" && validHeaderToken(req.GetDeliveryKey()) {
		httpReq.Header.Set("Idempotency-Key", req.GetDeliveryKey())
		httpReq.Header.Set("X-Silo-Delivery-Key", req.GetDeliveryKey())
	}
	if secret := fields["signing_secret"].GetStringValue(); secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(payload)
		httpReq.Header.Set("X-Silo-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	if bearer != "" {
		httpReq.Header.Set("Authorization", "Bearer "+bearer)
	}

	resp, err := s.webhookHTTP.Do(httpReq)
	if err != nil {
		if strings.Contains(err.Error(), "refusing connection to non-public IP") {
			return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DESTINATION_INVALID, "Webhook target resolved to a private or loopback IP address."), nil
		}
		return retryOutcome("Couldn't reach the webhook endpoint.", 0), nil
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DELIVERED, ""), nil
	case resp.StatusCode < 400:
		return retryOutcome(fmt.Sprintf("The webhook endpoint redirected the request (%d).", resp.StatusCode), 0), nil
	case resp.StatusCode == http.StatusGone:
		return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_DESTINATION_INVALID, "The webhook endpoint answered 410 Gone."), nil
	case resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return retryOutcome(fmt.Sprintf("The webhook endpoint answered %d.", resp.StatusCode), parseRetryAfterHeader(resp.Header)), nil
	default:
		return outcome(pluginv1.NotificationSendOutcome_NOTIFICATION_SEND_OUTCOME_FAILED, fmt.Sprintf("The webhook endpoint answered %d.", resp.StatusCode)), nil
	}
}
