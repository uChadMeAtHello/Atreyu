// Package proxy implements Atreyu's clean-room :8788 TLS/HTTP Recording Proxy
// with per-instance ECDSA P-256 Root CA generation, strict per-origin upstream
// socket isolation (eliminating CVE-2026-138591), and connect-time DNS-rebinding
// protection.
package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Authority manages an internal ECDSA P-256 MITM Root CA and dynamically signs
// short-lived in-memory leaf certificates for authorized HTTPS targets.
type Authority struct {
	caCert        *x509.Certificate
	caKey         *ecdsa.PrivateKey
	caCertPEM     []byte
	caFingerprint string

	mu        sync.Mutex
	leafCache map[string]*tls.Certificate
}

// LoadOrCreateAuthority loads an existing MITM Root CA from dir or generates a
// fresh ECDSA P-256 Root CA with 0400 private-key permissions.
func LoadOrCreateAuthority(dir string) (*Authority, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	certPath := filepath.Join(dir, "mitm-ca.crt")
	keyPath := filepath.Join(dir, "mitm-ca.key")

	if certPEM, err := os.ReadFile(certPath); err == nil {
		if keyPEM, err := os.ReadFile(keyPath); err == nil {
			if auth, err := parseAuthority(certPEM, keyPEM); err == nil {
				return auth, nil
			}
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"Atreyu Authorized Security Assessment CA"},
			CommonName:   "Atreyu Ephemeral Inspection Root CA",
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(2 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	_ = os.Remove(certPath)
	_ = os.Remove(keyPath)
	if err := os.WriteFile(certPath, certPEM, 0o444); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o400); err != nil {
		return nil, err
	}

	return parseAuthority(certPEM, keyPEM)
}

func parseAuthority(certPEM, keyPEM []byte) (*Authority, error) {
	cBlock, _ := pem.Decode(certPEM)
	kBlock, _ := pem.Decode(keyPEM)
	if cBlock == nil || kBlock == nil {
		return nil, errors.New("proxy: invalid PEM block in MITM CA files")
	}
	caCert, err := x509.ParseCertificate(cBlock.Bytes)
	if err != nil {
		return nil, err
	}
	caKey, err := x509.ParseECPrivateKey(kBlock.Bytes)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(cBlock.Bytes)
	return &Authority{
		caCert:        caCert,
		caKey:         caKey,
		caCertPEM:     certPEM,
		caFingerprint: hex.EncodeToString(sum[:]),
		leafCache:     make(map[string]*tls.Certificate),
	}, nil
}

// CertPEM returns the public PEM Root CA certificate for client/tool trust configuration.
func (a *Authority) CertPEM() []byte { return a.caCertPEM }

// FingerprintSHA256 returns the SHA-256 hex digest of the Root CA DER bytes.
func (a *Authority) FingerprintSHA256() string { return a.caFingerprint }

// LeafForHost returns a cached or freshly minted 24-hour TLS certificate for host.
func (a *Authority) LeafForHost(host string) (*tls.Certificate, error) {
	cleanHost := strings.ToLower(strings.TrimSpace(host))
	if h, _, err := net.SplitHostPort(cleanHost); err == nil {
		cleanHost = h
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	if cached, ok := a.leafCache[cleanHost]; ok && cached.Leaf != nil && time.Until(cached.Leaf.NotAfter) > time.Hour {
		return cached, nil
	}
	if len(a.leafCache) >= 256 {
		a.leafCache = make(map[string]*tls.Certificate)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cleanHost},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(cleanHost); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{cleanHost}
	}

	der, err := x509.CreateCertificate(rand.Reader, tpl, a.caCert, &leafKey.PublicKey, a.caKey)
	if err != nil {
		return nil, err
	}
	parsedLeaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, a.caCert.Raw},
		PrivateKey:  leafKey,
		Leaf:        parsedLeaf,
	}
	a.leafCache[cleanHost] = tlsCert
	return tlsCert, nil
}

func randSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}
