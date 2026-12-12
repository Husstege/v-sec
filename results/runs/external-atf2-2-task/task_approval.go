package access

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"time"

	kaspb "github.com/opentdf/platform/protocol/go/kas"
	ctxAuth "github.com/opentdf/platform/service/pkg/auth"
)

// The issuer binds invoice and field labels to the exact policy and wrapped DEK.
type taskGrant struct {
	Version        string
	Task           string
	Subject        string
	AgentJKT       string
	Invoice        int
	Field          string
	PolicyHash     string
	WrappedKeyHash string
	Recipient      string
	Expires        int64
}

func taskDigest(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func (p *Provider) taskDecision(ctx context.Context, headers http.Header, body *kaspb.UnsignedRewrapRequest, subject string) string {
	payload, err := base64.RawURLEncoding.DecodeString(headers.Get("X-Task-Grant"))
	signature, serr := base64.RawURLEncoding.DecodeString(headers.Get("X-Task-Signature"))
	trusted, kerr := hex.DecodeString(os.Getenv("TASK_APPROVER_PUBLIC_HEX"))
	if err != nil || serr != nil || kerr != nil || len(trusted) != ed25519.PublicKeySize || !ed25519.Verify(trusted, payload, signature) {
		return "task_signature_invalid"
	}
	var grant taskGrant
	if json.Unmarshal(payload, &grant) != nil || grant.Version != "invoice-task/v1" || grant.Task == "" || grant.Task != headers.Get("X-Task-ID") || grant.Invoice != 427 || grant.Field == "" {
		return "task_invalid"
	}
	if time.Now().Unix() >= grant.Expires {
		return "task_expired"
	}
	proof := ctxAuth.GetJWKFromContext(ctx, p.Logger)
	if subject == "" || subject != grant.Subject || proof == nil {
		return "task_agent_mismatch"
	}
	thumb, err := proof.Thumbprint(crypto.SHA256)
	if err != nil || base64.RawURLEncoding.EncodeToString(thumb) != grant.AgentJKT {
		return "task_agent_mismatch"
	}
	key, rest := pem.Decode([]byte(body.GetClientPublicKey()))
	if key == nil || len(rest) != 0 || taskDigest(key.Bytes) != grant.Recipient {
		return "task_recipient_mismatch"
	}
	reqs := body.GetRequests()
	if len(reqs) != 1 || len(reqs[0].GetKeyAccessObjects()) != 1 {
		return "task_object_mismatch"
	}
	policy, err := base64.StdEncoding.DecodeString(reqs[0].GetPolicy().GetBody())
	wrapped := reqs[0].GetKeyAccessObjects()[0].GetKeyAccessObject().GetWrappedKey()
	if err != nil || len(wrapped) == 0 || taskDigest(policy) != grant.PolicyHash || taskDigest(wrapped) != grant.WrappedKeyHash {
		return "task_object_mismatch"
	}
	return ""
}
