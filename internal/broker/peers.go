package broker

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"time"

	"github.com/ostiara/ostiara/internal/api"
)

// PeerHeader marks a request one broker replica passed to another, which answers it itself.
const PeerHeader = "X-Ostiara-Peer"

// Peers are the other broker replicas. Each keeps the recordings of the shells it ran, so a
// replay that reaches the wrong replica is passed to the right one.
type Peers struct {
	Addrs  map[string]string // replica name -> host:port, this one included or not
	Client *http.Client
	Scheme string // https, or http for local development
}

// PinnedTLS trusts only the certificate this broker serves itself. All replicas mount the same
// one, and it needn't name each pod, which a certificate you bring wouldn't.
func PinnedTLS(own tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // replaced by the pin below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 || len(own.Certificate) == 0 || !bytes.Equal(raw[0], own.Certificate[0]) {
				return errors.New("peer broker doesn't present this broker's certificate")
			}
			return nil
		},
	}
}

// NewPeers builds the peer client; tlsConf nil means plain HTTP.
func NewPeers(addrs map[string]string, tlsConf *tls.Config) *Peers {
	scheme := "http"
	if tlsConf != nil {
		scheme = "https"
	}
	return &Peers{
		Addrs:  addrs,
		Scheme: scheme,
		Client: &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{TLSClientConfig: tlsConf}},
	}
}

// ask passes r to replica name and copies its answer to w. It returns false, writing nothing,
// if that replica hasn't got the recording.
func (p *Peers) ask(w http.ResponseWriter, r *http.Request, self, name string) (bool, error) {
	addr, ok := p.Addrs[name]
	if !ok {
		return false, fmt.Errorf("unknown broker replica %q", name)
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, p.Scheme+"://"+addr+r.URL.Path, nil)
	if err != nil {
		return false, err
	}
	for _, h := range []string{"Authorization", api.UserHeader} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	req.Header.Set(PeerHeader, self)
	resp, err := p.Client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
	return true, nil
}

// others lists the replicas other than self, in a stable order.
func (p *Peers) others(self string) []string {
	var names []string
	for n := range p.Addrs {
		if n != self {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names
}
