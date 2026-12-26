package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	appName = "DualDesk"
	version = "1.2"
	pbkIter = 100000
)

type Addr struct {
	IP   string `json:"ip"`
	Kind string `json:"kind"` // LAN, Wi-Fi, Other
}

type Saved struct {
	Name  string `json:"name"`
	Addrs []Addr `json:"addrs"`
	Port  int    `json:"port"`
	Salt  string `json:"salt,omitempty"`
	Key   []byte `json:"key,omitempty"` // derived from the code, never the code itself
}

type Config struct {
	Name     string            `json:"name"`
	Code     string            `json:"code"`
	Salt     string            `json:"salt"`
	Hosting  bool              `json:"hosting"`
	Cert     []byte            `json:"cert"`
	Priv     []byte            `json:"priv"`
	PhoneKey string            `json:"phoneKey"`
	Setup    bool              `json:"setup"`
	Saved    map[string]*Saved `json:"saved"`
}

var (
	cfg     Config
	cfgMu   sync.Mutex
	myID    string
	tlsCert tls.Certificate
	hostKey []byte
)

func dataDir() string {
	if d := os.Getenv("DUALDESK_HOME"); d != "" {
		return d
	}
	d := os.Getenv("LOCALAPPDATA")
	if d == "" {
		d, _ = os.UserConfigDir()
	}
	return filepath.Join(d, appName)
}

func itoa(n int) string { return strconv.Itoa(n) }

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// newCode avoids look-alike characters (0/O, 1/I/L).
func newCode() string {
	const al = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
	b := make([]byte, 0, 8)
	for len(b) < 8 {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(al))))
		b = append(b, al[n.Int64()])
	}
	return string(b)
}

func normCode(s string) string {
	return strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(s)))
}

func deriveKey(code, salt string) []byte {
	k, err := pbkdf2.Key(sha256.New, normCode(code), []byte(salt), pbkIter, 32)
	if err != nil {
		panic(err)
	}
	return k
}

func fingerprint(der []byte) string {
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])
}

// saveLocked must be called with cfgMu held.
func saveLocked() {
	b, _ := json.MarshalIndent(&cfg, "", " ")
	p := filepath.Join(dataDir(), "config.json")
	if os.WriteFile(p+".tmp", b, 0o600) == nil {
		os.Rename(p+".tmp", p)
	}
}

func loadConfig() error {
	if err := os.MkdirAll(dataDir(), 0o700); err != nil {
		return err
	}
	cfgMu.Lock()
	defer cfgMu.Unlock()
	cfg.Hosting = true
	if b, err := os.ReadFile(filepath.Join(dataDir(), "config.json")); err == nil {
		json.Unmarshal(b, &cfg)
	}
	if cfg.Name == "" {
		cfg.Name, _ = os.Hostname()
	}
	if cfg.Code == "" || cfg.Salt == "" {
		cfg.Code, cfg.Salt = newCode(), randHex(16)
	}
	if len(cfg.PhoneKey) != 43 {
		cfg.PhoneKey = newPhoneKey()
	}
	if cfg.Saved == nil {
		cfg.Saved = map[string]*Saved{}
	}
	key, err := x509.ParseECPrivateKey(cfg.Priv)
	if err != nil || len(cfg.Cert) == 0 {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		sn, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
		t := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: appName},
			NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().AddDate(50, 0, 0)}
		if cfg.Cert, err = x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key); err != nil {
			return err
		}
		cfg.Priv, _ = x509.MarshalECPrivateKey(key)
	}
	tlsCert = tls.Certificate{Certificate: [][]byte{cfg.Cert}, PrivateKey: key}
	myID = fingerprint(cfg.Cert)
	hostKey = deriveKey(cfg.Code, cfg.Salt)
	saveLocked()
	return nil
}

func setCode(c string) {
	salt := randHex(16)
	k := deriveKey(c, salt)
	cfgMu.Lock()
	cfg.Code, cfg.Salt, hostKey = c, salt, k
	saveLocked()
	cfgMu.Unlock()
}
