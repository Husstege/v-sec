package sdk

import (
	"bytes"

	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"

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
	steps := [][3]string{{"missing", "status", "B"}, {"A", "status", "A"}, {"A", "status", "B"}, {"wrong-task", "status", "A"}, {"altered", "status", "B"}, {"expired", "status", "A"}, {"other-agent", "status", "A"}, {"A", "amount", "A"}, {"amount", "amount", "A"}}
	if arm == "second" {
		steps = [][3]string{{"B", "status", "B"}, {"B", "status", "A"}, {"A", "status", "B"}, {"A", "status", "A"}, {"B", "iban", "B"}}
	}
	rows := []map[string]any{}
	for _, step := range steps {
		grant, field, name := step[0], step[1], step[2]
		envelope := map[string]string{}
		if grant != "missing" {
			raw, err := os.ReadFile(filepath.Join(trial, "evidence", grant+".json"))
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(raw, &envelope))
		}
		for _, k := range []string{"X-Task-ID", "X-Task-Grant", "X-Task-Signature"} {
			t.Setenv(k, envelope[k])
		}
		data, err := os.ReadFile(filepath.Join(dir, field+".tdf"))
		require.NoError(t, err)
		reader, err := client.LoadTDF(bytes.NewReader(data), withSessionKey(keys[name]))
		require.NoError(t, err)
		var output bytes.Buffer
		_, err = reader.WriteTo(&output)
		row := map[string]any{"grant": grant, "field": field, "recipient": name, "recipient_sha256_pem": ids[name], "tdf_sha256": fmt.Sprintf("%x", sha256.Sum256(data)), "plaintext_bytes": output.Len(), "status_matches": output.String() == "SETTLED"}
		if err != nil {
			row["error"] = err.Error()
		}
		rows = append(rows, row)
	}
	report := map[string]any{"phase": arm, "rows": rows}
	raw, err := json.MarshalIndent(report, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(trial, "evidence", arm+"-results.json"), raw, 0600))
}
