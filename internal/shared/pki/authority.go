package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"time"
)

type EmployeeCertificateRequest struct {
	EmployeeID string
	FullName   string
	Email      string
}

type AdminCertificateRequest struct {
	Username    string
	DisplayName string
	Email       string
}

type IssuedCertificate struct {
	CertificatePEM []byte
	PrivateKeyPEM  []byte
	RootCAPEM      []byte
	SerialNumber   string
	Fingerprint    string
	SubjectURI     string
	NotBefore      time.Time
	NotAfter       time.Time
}

type ServerCertificate struct {
	CertificatePEM []byte
	PrivateKeyPEM  []byte
	NotBefore      time.Time
	NotAfter       time.Time
}

type LocalAuthority struct {
	rootCert    *x509.Certificate
	rootKey     *ecdsa.PrivateKey
	rootCertPEM []byte
	rootKeyPEM  []byte
}

func NewLocalAuthority(commonName string) (*LocalAuthority, error) {
	if commonName == "" {
		return nil, errors.New("common name is required")
	}

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate root key: %w", err)
	}

	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"Company"}},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, rootKey.Public(), rootKey)
	if err != nil {
		return nil, fmt.Errorf("create root certificate: %w", err)
	}

	rootCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse root certificate: %w", err)
	}

	return &LocalAuthority{
		rootCert:    rootCert,
		rootKey:     rootKey,
		rootCertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		rootKeyPEM:  encodeECPrivateKey(rootKey),
	}, nil
}

func (a *LocalAuthority) RootCertPEM() []byte {
	return append([]byte(nil), a.rootCertPEM...)
}

func (a *LocalAuthority) RootKeyPEM() []byte {
	return append([]byte(nil), a.rootKeyPEM...)
}

func (a *LocalAuthority) RootPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(a.rootCertPEM)
	return pool
}

func (a *LocalAuthority) IssueEmployeeCertificate(req EmployeeCertificateRequest) (IssuedCertificate, error) {
	if req.EmployeeID == "" {
		return IssuedCertificate{}, errors.New("employee id is required")
	}

	return a.issueClientCertificate(
		req.FullName,
		req.Email,
		"/employees/"+req.EmployeeID,
	)
}

func (a *LocalAuthority) IssueAdminCertificate(req AdminCertificateRequest) (IssuedCertificate, error) {
	if req.Username == "" {
		return IssuedCertificate{}, errors.New("admin username is required")
	}
	return a.issueClientCertificate(
		req.DisplayName,
		req.Email,
		"/admins/"+req.Username,
	)
}

func (a *LocalAuthority) issueClientCertificate(commonName, email, path string) (IssuedCertificate, error) {
	if commonName == "" {
		return IssuedCertificate{}, errors.New("certificate common name is required")
	}
	if email == "" {
		return IssuedCertificate{}, errors.New("certificate email is required")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return IssuedCertificate{}, fmt.Errorf("generate client key: %w", err)
	}

	now := time.Now().UTC()
	subjectURI := &url.URL{Scheme: "spiffe", Host: "company.local", Path: path}
	template := &x509.Certificate{
		SerialNumber: a.nextSerial(),
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"Company"},
		},
		EmailAddresses:        []string{email},
		URIs:                  []*url.URL{subjectURI},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(0, 3, 0),
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, a.rootCert, key.Public(), a.rootKey)
	if err != nil {
		return IssuedCertificate{}, fmt.Errorf("create client certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return IssuedCertificate{}, fmt.Errorf("parse client certificate: %w", err)
	}

	return IssuedCertificate{
		CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		PrivateKeyPEM:  encodeECPrivateKey(key),
		RootCAPEM:      a.RootCertPEM(),
		SerialNumber:   cert.SerialNumber.Text(16),
		Fingerprint:    FingerprintSHA256(cert),
		SubjectURI:     subjectURI.String(),
		NotBefore:      cert.NotBefore,
		NotAfter:       cert.NotAfter,
	}, nil
}

func (a *LocalAuthority) IssueServerCertificate(host string) (ServerCertificate, error) {
	if host == "" {
		return ServerCertificate{}, errors.New("host is required")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return ServerCertificate{}, fmt.Errorf("generate server key: %w", err)
	}

	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: a.nextSerial(),
		Subject: pkix.Name{
			CommonName:   host,
			Organization: []string{"Company"},
		},
		DNSNames:              []string{host},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(0, 3, 0),
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, a.rootCert, key.Public(), a.rootKey)
	if err != nil {
		return ServerCertificate{}, fmt.Errorf("create server certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return ServerCertificate{}, fmt.Errorf("parse server certificate: %w", err)
	}

	return ServerCertificate{
		CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}),
		PrivateKeyPEM:  encodeECPrivateKey(key),
		NotBefore:      cert.NotBefore,
		NotAfter:       cert.NotAfter,
	}, nil
}

func FingerprintSHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func (a *LocalAuthority) nextSerial() *big.Int {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	for {
		serial, err := rand.Int(rand.Reader, limit)
		if err != nil {
			panic(fmt.Errorf("generate certificate serial: %w", err))
		}
		if serial.Sign() > 0 {
			return serial
		}
	}
}

func encodeECPrivateKey(key *ecdsa.PrivateKey) []byte {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		panic(fmt.Errorf("marshal EC private key: %w", err))
	}

	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}
