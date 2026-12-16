package rke2cert

import (
	"crypto/x509"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	nodev1 "github.com/harvester/node-manager/pkg/apis/node.harvesterhci.io/v1beta1"
)

// RKE2 data directories scanned for certificates, relative to the RKE2 data root.
var tlsDirs = []string{"server/tls", "agent"}

// Scan reads every *.crt below the RKE2 tls directories under dataDir and
// returns the certificate inventory. Backup directories (tls-<timestamp>) are
// not scanned because they have a different name.
func Scan(dataDir string) ([]nodev1.CertificateInfo, error) {
	var infos []nodev1.CertificateInfo
	for _, d := range tlsDirs {
		root := filepath.Join(dataDir, d)
		err := filepath.WalkDir(root, func(path string, e fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return filepath.SkipDir
				}
				return err
			}
			if e.IsDir() {
				// agent/ holds containerd data and tls-<timestamp> backups: only its top-level files are certs.
				if path != root && d == "agent" {
					return filepath.SkipDir
				}
				if strings.HasPrefix(e.Name(), "tls-") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(e.Name(), ".crt") {
				return nil
			}
			certs, err := parseFile(path)
			if err != nil {
				return nil // unreadable or non-PEM file: ignore, keep scanning
			}
			rel, _ := filepath.Rel(dataDir, path)
			for _, c := range certs {
				infos = append(infos, toInfo(rel, c))
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Slice(infos, func(i, j int) bool {
		if infos[i].Filename != infos[j].Filename {
			return infos[i].Filename < infos[j].Filename
		}
		return infos[i].Subject < infos[j].Subject
	})
	return infos, nil
}

func parseFile(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	return certs, nil
}

func toInfo(rel string, c *x509.Certificate) nodev1.CertificateInfo {
	base := strings.TrimSuffix(filepath.Base(rel), ".crt")
	for _, p := range []string{"client-", "serving-"} {
		base = strings.TrimPrefix(base, p)
	}
	var usages []string
	for _, u := range c.ExtKeyUsage {
		switch u {
		case x509.ExtKeyUsageServerAuth:
			usages = append(usages, "ServerAuth")
		case x509.ExtKeyUsageClientAuth:
			usages = append(usages, "ClientAuth")
		}
	}
	return nodev1.CertificateInfo{
		Service:   base,
		Filename:  rel,
		Subject:   c.Subject.String(),
		Issuer:    c.Issuer.String(),
		IsCA:      c.IsCA,
		Usages:    usages,
		NotBefore: metav1.NewTime(c.NotBefore),
		NotAfter:  metav1.NewTime(c.NotAfter),
	}
}

// Expirations returns the earliest NotAfter over leaf certificates and over CAs.
// A nil result means there is no certificate of that kind.
func Expirations(infos []nodev1.CertificateInfo) (leaf, ca *metav1.Time) {
	for _, i := range infos {
		t := i.NotAfter
		if i.IsCA {
			if ca == nil || t.Before(ca) {
				ca = &t
			}
			continue
		}
		if leaf == nil || t.Before(leaf) {
			leaf = &t
		}
	}
	return leaf, ca
}

// AllLeavesReissued reports whether there is at least one leaf certificate after
// the rotation and every leaf differs from the pre-rotation one (same file, same
// subject, different NotBefore or NotAfter). Comparing against the previous scan
// avoids depending on the issuer's clock.
func AllLeavesReissued(before, after []nodev1.CertificateInfo) bool {
	type key struct{ file, subject string }
	old := map[key]nodev1.CertificateInfo{}
	for _, i := range before {
		if !i.IsCA {
			old[key{i.Filename, i.Subject}] = i
		}
	}
	n := 0
	for _, i := range after {
		if i.IsCA {
			continue
		}
		n++
		if o, ok := old[key{i.Filename, i.Subject}]; ok && o.NotBefore.Equal(&i.NotBefore) && o.NotAfter.Equal(&i.NotAfter) {
			return false
		}
	}
	return n > 0
}
