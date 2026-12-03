package diagnostics

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"software.sslmate.com/src/go-pkcs12"
)

// Public JVM stores may use JKS or PKCS#12. Only Java trust-anchor certificate
// bags are accepted; no private key API is called. Public default/empty store
// passwords are format defaults, never user credentials or Keychain material.
func publicTrustSubjects(raw []byte) ([]string, error) {
	if len(raw) > 2<<20 {
		return nil, errors.New("trust store limit")
	}
	if len(raw) >= 4 && binary.BigEndian.Uint32(raw[:4]) == 0xfeedfeed {
		return jksSubjects(raw)
	}
	if e := boundedPKCS12(raw); e != nil {
		return nil, e
	}
	certs, e := pkcs12.DecodeTrustStore(raw, pkcs12.DefaultPassword)
	if e != nil {
		certs, e = pkcs12.DecodeTrustStore(raw, "")
	}
	if e != nil {
		return nil, e
	}
	if len(certs) > 4096 {
		return nil, errors.New("certificate count limit")
	}
	names := make([]string, 0, len(certs))
	for _, c := range certs {
		names = append(names, c.Subject.CommonName)
	}
	return names, nil
}

type contentInfo struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue `asn1:"tag:0,explicit"`
}

func der(raw []byte, value any) error {
	rest, e := asn1.Unmarshal(raw, value)
	if e != nil || len(rest) != 0 {
		return errors.New("invalid trust store DER")
	}
	return nil
}

// Check KDF work before entering a library that intentionally accepts arbitrary
// iteration counts. Unknown algorithms stay unknown, never an unbounded CPU job.
func boundedPKCS12(raw []byte) error {
	bad := errors.New("unsupported or excessive PKCS12 work")
	var pfx struct {
		Version int
		Safe    contentInfo
		MAC     struct {
			Digest struct {
				Algorithm pkix.AlgorithmIdentifier
				Value     []byte
			}
			Salt       []byte
			Iterations int `asn1:"optional,default:1"`
		} `asn1:"optional"`
	}
	if der(raw, &pfx) != nil || pfx.Version != 3 || pfx.MAC.Iterations < 0 || pfx.MAC.Iterations > 100000 {
		return bad
	}
	oid := func(s string, v asn1.ObjectIdentifier) bool { return v.String() == s }
	switch pfx.MAC.Digest.Algorithm.Algorithm.String() {
	case "", "1.3.14.3.2.26", "2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.2", "2.16.840.1.101.3.4.2.3":
	default:
		return bad
	}
	if !oid("1.2.840.113549.1.7.1", pfx.Safe.Type) {
		return bad
	}
	var safe []byte
	if der(pfx.Safe.Content.Bytes, &safe) != nil {
		return bad
	}
	var infos []contentInfo
	if der(safe, &infos) != nil || len(infos) > 8 {
		return bad
	}
	for _, info := range infos {
		if oid("1.2.840.113549.1.7.1", info.Type) {
			continue
		}
		if !oid("1.2.840.113549.1.7.6", info.Type) {
			return bad
		}
		var encrypted struct {
			Version int
			Info    struct {
				Type      asn1.ObjectIdentifier
				Algorithm pkix.AlgorithmIdentifier
				Data      []byte `asn1:"tag:0,optional"`
			}
		}
		if der(info.Content.Bytes, &encrypted) != nil {
			return bad
		}
		algorithm := encrypted.Info.Algorithm
		iterations := 0
		switch algorithm.Algorithm.String() {
		case "1.2.840.113549.1.12.1.3", "1.2.840.113549.1.12.1.6":
			var p struct {
				Salt       []byte
				Iterations int
			}
			if der(algorithm.Parameters.FullBytes, &p) != nil {
				return bad
			}
			iterations = p.Iterations
		case "1.2.840.113549.1.5.13":
			var p struct {
				KDF    pkix.AlgorithmIdentifier
				Cipher pkix.AlgorithmIdentifier
			}
			if der(algorithm.Parameters.FullBytes, &p) != nil || !oid("1.2.840.113549.1.5.12", p.KDF.Algorithm) {
				return bad
			}
			var kdf struct {
				Salt       asn1.RawValue
				Iterations int
				KeyLength  int                      `asn1:"optional"`
				PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
			}
			if der(p.KDF.Parameters.FullBytes, &kdf) != nil {
				return bad
			}
			iterations = kdf.Iterations
		default:
			return bad
		}
		if iterations < 1 || iterations > 100000 {
			return bad
		}
	}
	return nil
}
