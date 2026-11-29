package client

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestConfigRoundTrip(t *testing.T) {
	t.Setenv("OSTIARA_CONFIG", filepath.Join(t.TempDir(), "sub", "config.json"))
	if c, err := LoadConfig(); err != nil || c.Broker != "" {
		t.Fatalf("nothing saved: %+v %v", c, err)
	}
	path, err := SaveConfig(Config{Broker: "https://b", CA: "PEM", ServerName: "n"})
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("config mode %v, want 0600", info.Mode().Perm())
	}
	if c, _ := LoadConfig(); c.Broker != "https://b" || c.CA != "PEM" || c.ServerName != "n" {
		t.Fatalf("loaded %+v", c)
	}
}

// A certificate for the in-cluster name works through an address it doesn't list, with ServerName.
func TestServerName(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("[]")) }))
	srv.StartTLS()
	defer srv.Close()
	// httptest's certificate is for example.com and 127.0.0.1; reach it as localhost so the host doesn't match.
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})

	c := New("https://localhost:"+port, "alice")
	c.TrustCAPEM(ca)
	if _, err := c.ListSessions(context.Background(), ""); err == nil {
		t.Fatal("host not in the certificate: want a TLS error")
	}
	c.ServerName("example.com")
	if _, err := c.ListSessions(context.Background(), ""); err != nil {
		t.Fatalf("with ServerName: %v", err)
	}
	if c.tls.ServerName != "example.com" || c.tls.MinVersion != tls.VersionTLS12 || c.tls.RootCAs == nil {
		t.Fatalf("tls config %+v", c.tls)
	}
}
