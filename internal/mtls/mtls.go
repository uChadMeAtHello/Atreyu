// Package mtls enforces strict Mutual TLS 1.3 (ECDSA P-256) authentication
// between the Atreyu Control Plane (atreyu-core) and the isolated Execution
// Sandbox (atreyu-runner).
//
// Threat Model & ARTEX Replacement:
//   - Upstream ARTEX ran untrusted scanner child processes inside the primary
//     server container or relied on a static bearer token (ARTEX_RUNNER_TOKEN).
//   - Atreyu eliminates static bearer tokens between Core and Runner, requiring
//     cryptographic mutual X.509 verification over TLS 1.3 only.
package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// BundlePaths holds the filesystem locations of the CA certificate and the
// local service's X.509 certificate and private key inside the Docker named volume.
type BundlePaths struct {
	CACertPath string
	CertPath   string
	KeyPath    string
}

// DefaultPaths builds standardized paths inside the /pki named volume for a
// given role ("core" or "runner").
func DefaultPaths(pkiDir, role string) BundlePaths {
	return BundlePaths{
		CACertPath: filepath.Join(pkiDir, "ca.crt"),
		CertPath:   filepath.Join(pkiDir, fmt.Sprintf("%s.crt", role)),
		KeyPath:    filepath.Join(pkiDir, fmt.Sprintf("%s.key", role)),
	}
}

// LoadServerTLSConfig constructs a fail-closed TLS 1.3 server configuration
// requiring valid client certificates signed by the internal Atreyu Root CA.
func LoadServerTLSConfig(paths BundlePaths) (*tls.Config, error) {
	cert, caPool, err := loadKeyPairAndCA(paths)
	if err != nil {
		return nil, err
	}

	return &tls.Config{
		// Lock strictly to TLS 1.3; TLS 1.3 forbids renegotiation and legacy
		// weak cipher suites by specification (RFC 8446).
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientCAs:    caPool,
		// Fail-closed: drop any TCP connection lacking a CA-signed client cert.
		ClientAuth: tls.RequireAndVerifyClientCert,
	}, nil
}

// LoadClientTLSConfig constructs a fail-closed TLS 1.3 client configuration
// pinned to the expected peer ServerName ("atreyu-runner").
func LoadClientTLSConfig(paths BundlePaths, expectedServerName string) (*tls.Config, error) {
	if expectedServerName == "" {
		return nil, errors.New("mtls: expectedServerName must not be empty")
	}
	cert, caPool, err := loadKeyPairAndCA(paths)
	if err != nil {
		return nil, err
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
		ServerName:   expectedServerName,
	}, nil
}

// loadKeyPairAndCA reads the local X.509 certificate pair and Root CA pool.
func loadKeyPairAndCA(paths BundlePaths) (tls.Certificate, *x509.CertPool, error) {
	cert, err := tls.LoadX509KeyPair(paths.CertPath, paths.KeyPath)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("mtls: load keypair (%s): %w", paths.CertPath, err)
	}

	caPEM, err := os.ReadFile(paths.CACertPath)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("mtls: read CA cert (%s): %w", paths.CACertPath, err)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return tls.Certificate{}, nil, errors.New("mtls: failed to parse PEM blocks from CA certificate")
	}

	return cert, caPool, nil
}
