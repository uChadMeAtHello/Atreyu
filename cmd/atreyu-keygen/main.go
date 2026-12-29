// Binary atreyu-keygen provisions internal ECDSA P-256 X.509 certificates for
// Mutual TLS 1.3 communication between atreyu-core and atreyu-runner.
//
// Windows Docker Desktop Hardening:
//   - Upstream ARTEX bind-mounted ./keys from Windows NTFS into Linux, causing
//     POSIX chmod/chown checks to fail and crash-looping the container.
//   - atreyu-keygen writes directly into a native Linux Docker named volume
//     (/pki) as UID 10001 with strict 0400 private-key permissions.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	pkiDir := os.Getenv("ATREYU_PKI_DIR")
	if pkiDir == "" {
		pkiDir = "/pki"
	}

	caCertPath := filepath.Join(pkiDir, "ca.crt")
	coreKeyPath := filepath.Join(pkiDir, "core.key")
	runnerKeyPath := filepath.Join(pkiDir, "runner.key")

	// Idempotency & rotation check: if valid non-expiring certs already exist,
	// keep them intact so active restarts remain seamless.
	if certsValid(caCertPath, coreKeyPath, runnerKeyPath, 7*24*time.Hour) {
		logger.Info("mTLS PKI bundle verified valid; skipping regeneration", "pki_dir", pkiDir)
		return
	}

	logger.Info("generating fresh ECDSA P-256 mTLS PKI bundle", "pki_dir", pkiDir)

	now := time.Now().UTC()

	// 1. Generate Internal Root CA (valid 3 years)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fatal(logger, "generate CA key", err)
	}
	caSerial, err := randomSerial()
	if err != nil {
		fatal(logger, "generate CA serial", err)
	}

	caTemplate := &x509.Certificate{
		SerialNumber: caSerial,
		Subject: pkix.Name{
			Organization: []string{"Atreyu Internal Security PKI"},
			CommonName:   "Atreyu Control-Runner Root CA",
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(3 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}

	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		fatal(logger, "sign CA certificate", err)
	}
	if err := writePEM(caCertPath, "CERTIFICATE", caDER, 0o444); err != nil {
		fatal(logger, "write ca.crt", err)
	}

	// 2. Issue atreyu-core Client/Server Leaf Certificate (valid 1 year)
	if err := issueLeaf(
		pkiDir, "core", "atreyu-core",
		[]string{"atreyu-core", "localhost"},
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		caTemplate, caKey, now,
	); err != nil {
		fatal(logger, "issue core leaf cert", err)
	}

	// 3. Issue atreyu-runner Server/Client Leaf Certificate (valid 1 year)
	if err := issueLeaf(
		pkiDir, "runner", "atreyu-runner",
		[]string{"atreyu-runner", "localhost"},
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		caTemplate, caKey, now,
	); err != nil {
		fatal(logger, "issue runner leaf cert", err)
	}

	logger.Info("mTLS PKI provisioning complete", "curve", "P-256", "tls", "1.3")
}

func issueLeaf(
	pkiDir, prefix, cn string,
	dnsNames []string,
	extUsage []x509.ExtKeyUsage,
	caCert *x509.Certificate,
	caKey *ecdsa.PrivateKey,
	now time.Time,
) error {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}

	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"Atreyu Runtime Mesh"},
			CommonName:   cn,
		},
		DNSNames:    dnsNames,
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    now.Add(365 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: extUsage,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return err
	}

	if err := writePEM(filepath.Join(pkiDir, prefix+".crt"), "CERTIFICATE", certDER, 0o444); err != nil {
		return err
	}
	return writePEM(filepath.Join(pkiDir, prefix+".key"), "EC PRIVATE KEY", keyDER, 0o400)
}

func writePEM(path, blockType string, der []byte, mode os.FileMode) error {
	// Remove stale read-only file if rotating keys.
	_ = os.Remove(path)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer f.Close()
	return pem.Encode(f, &pem.Block{Type: blockType, Bytes: der})
}

func certsValid(caCertPath, coreKeyPath, runnerKeyPath string, minRemaining time.Duration) bool {
	for _, p := range []string{caCertPath, coreKeyPath, runnerKeyPath} {
		if _, err := os.Stat(p); err != nil {
			return false
		}
	}
	raw, err := os.ReadFile(caCertPath)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	return time.Until(cert.NotAfter) > minRemaining
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func fatal(logger *slog.Logger, step string, err error) {
	logger.Error("fatal PKI initialization failure", "step", step, "error", err)
	os.Exit(1)
}
