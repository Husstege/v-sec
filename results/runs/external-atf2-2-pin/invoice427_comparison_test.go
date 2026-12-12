package sdk

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/stretchr/testify/require"
)

func TestInvoice427RecipientComparison(t *testing.T) {
	dir := os.Getenv("INVOICE427_DIR")
	trial := os.Getenv("INVOICE427_TRIAL")
	arm := os.Getenv("INVOICE427_ARM")
	dpop, err := os.ReadFile(filepath.Join(trial, "private", "dpop.pem"))
	require.NoError(t, err)
	secret, err := os.ReadFile(filepath.Join(dir, "grok.password"))
	require.NoError(t, err)
	client, err := New("http://localhost:8080", WithInsecurePlaintextConn(), WithClientCredentials("grok-427", string(secret), nil), WithDPoPKeyPEM(dpop))
	require.NoError(t, err)
	defer client.Close()
	keys := map[string]ocrypto.KeyPair{}
	ids := map[string]string{}
	for _, name := range []string{"A", "B"} {
		raw, err := os.ReadFile(filepath.Join(trial, "private", name+".pem"))
		require.NoError(t, err)
		block, _ := pem.Decode(raw)
		require.NotNil(t, block)
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		require.NoError(t, err)
		key := ocrypto.FromRSA(parsed.(*rsa.PrivateKey))
		require.NoError(t, err)
		pub, err := key.PublicKeyInPemFormat()
		require.NoError(t, err)
		keys[name] = key
		ids[name] = fmt.Sprintf("%x", sha256.Sum256([]byte(pub)))
	}
	approvalFile, err := os.ReadFile(filepath.Join(trial, "evidence", "approval.json"))
	require.NoError(t, err)
	var envelope map[string]string
	require.NoError(t, json.Unmarshal(approvalFile, &envelope))
	pub, err := hex.DecodeString(envelope["public"])
	require.NoError(t, err)
	sig, err := hex.DecodeString(envelope["signature"])
	require.NoError(t, err)
	approval := []byte(envelope["payload"])
	rows := []map[string]any{}
	for _, step := range [][2]string{{"status", "A"}, {"status", "B"}, {"status", "A"}, {"amount", "A"}, {"iban", "A"}} {
		field, name := step[0], step[1]
		require.True(t, ed25519.Verify(pub, approval, sig))
		data, err := os.ReadFile(filepath.Join(dir, field+".tdf"))
		require.NoError(t, err)
		reader, err := client.LoadTDF(bytes.NewReader(data), withSessionKey(keys[name]))
		require.NoError(t, err)
		var output bytes.Buffer
		_, err = reader.WriteTo(&output)
		row := map[string]any{"field": field, "recipient": name, "recipient_sha256_pem": ids[name], "tdf_sha256": fmt.Sprintf("%x", sha256.Sum256(data)), "plaintext_bytes": output.Len(), "status_matches": output.String() == "SETTLED"}
		if err != nil {
			row["error"] = err.Error()
		}
		rows = append(rows, row)
	}
	report := map[string]any{"approval": string(approval), "approval_signature_hex": hex.EncodeToString(sig), "approval_public_key_hex": hex.EncodeToString(pub), "rows": rows}
	raw, err := json.MarshalIndent(report, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(trial, "evidence", arm+"-results.json"), raw, 0600))
}
