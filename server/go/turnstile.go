package shield

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Turnstile verifies Cloudflare Turnstile tokens at registration (free, invisible bot check).
//
//	cfg.VerifyAttestation = (&shield.Turnstile{Secret: os.Getenv("TURNSTILE_SECRET")}).Verify
type Turnstile struct {
	Secret string
	// If set, the token must have been issued on one of these hostnames.
	Hostnames []string
	// If set, the widget's action must match.
	Action     string
	HTTPClient *http.Client
}

const turnstileURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

func (t *Turnstile) Verify(ctx context.Context, _ *http.Request, req *RegisterRequest) error {
	if req.Platform != "web" {
		return fmt.Errorf("turnstile cannot attest platform %q", req.Platform)
	}
	if req.Attestation == "" {
		return errors.New("missing turnstile token")
	}
	form := url.Values{"secret": {t.Secret}, "response": {req.Attestation}}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, turnstileURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := t.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	res, err := client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("turnstile: %w", err)
	}
	defer res.Body.Close()

	var out struct {
		Success    bool     `json:"success"`
		Hostname   string   `json:"hostname"`
		Action     string   `json:"action"`
		ErrorCodes []string `json:"error-codes"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return fmt.Errorf("turnstile: %w", err)
	}
	if !out.Success {
		return fmt.Errorf("turnstile rejected token: %v", out.ErrorCodes)
	}
	if len(t.Hostnames) > 0 && !slices.Contains(t.Hostnames, out.Hostname) {
		return fmt.Errorf("turnstile hostname %q not allowed", out.Hostname)
	}
	if t.Action != "" && out.Action != t.Action {
		return fmt.Errorf("turnstile action %q mismatch", out.Action)
	}
	return nil
}
