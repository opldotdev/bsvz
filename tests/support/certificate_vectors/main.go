// Command certificate_vectors writes src/auth/fixtures/certificate_vectors.json: BRC-52 certificates
// issued and signed by go-sdk's auth/certificates, the reference for src/auth/vectors.zig.
//
//	go run . > ../../../src/auth/fixtures/certificate_vectors.json
//
// Keys, types and serial numbers are fixed. The field keys and IVs are random in go-sdk; each run
// records the ones it used, so the fixture differs between runs and stays valid.
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/bsv-blockchain/go-sdk/auth/certificates"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"
)

type field struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cert struct {
	Type               string  `json:"type"`
	SerialNumber       string  `json:"serial_number"`
	Subject            string  `json:"subject_hex"`
	Certifier          string  `json:"certifier_hex"`
	RevocationOutpoint string  `json:"revocation_outpoint"`
	Fields             []field `json:"fields"`
	Signature          string  `json:"signature_hex"`
	BytesToSign        string  `json:"bytes_to_sign_hex"`
	Binary             string  `json:"binary_hex"`
}

// holderField: one field of a certificate issued for a subject: its plaintext, the field key the
// subject recovers from the keyring, and the keyring entry.
type holderField struct {
	Name      string `json:"name"`
	Plaintext string `json:"plaintext"`
	FieldKey  string `json:"field_key_hex"`
	Keyring   string `json:"keyring"`
}

type issued struct {
	Case          string        `json:"case"`
	CertifierPriv string        `json:"certifier_priv_hex"`
	SubjectPriv   string        `json:"subject_priv_hex"`
	Certificate   cert          `json:"certificate"`
	Fields        []holderField `json:"fields"`
}

type signed struct {
	Case          string `json:"case"`
	CertifierPriv string `json:"certifier_priv_hex"`
	Certificate   cert   `json:"certificate"`
}

type doc struct {
	Issued []issued `json:"issued"`
	Signed []signed `json:"signed"`
}

const (
	certifierHex = "0b8c4e0f6a1c2d3e4f5061728394a5b6c7d8e9fa0b1c2d3e4f5061728394a5b6"
	subjectHex   = "5f3e2d1c0b0a99887766554433221100ffeeddccbbaa99887766554433221100"
	// handleType: base64(SHA-256("metanet-handles handle certificate v1")) (BRC-169 §4.5).
	handleType = "XgCFdUfxEcI+3xtDjsIuSAjMl5EwzCUjsQc45ds1lC8="
	// otherType: base64 of 32 bytes 0x01..0x20.
	otherType = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func priv(h string) *ec.PrivateKey { return must(ec.PrivateKeyFromHex(h)) }

func serial(b byte) string {
	s := make([]byte, 32)
	for i := range s {
		s[i] = b + byte(i)
	}
	return base64.StdEncoding.EncodeToString(s)
}

func b64(s string) wallet.StringBase64 {
	return wallet.StringBase64(base64.StdEncoding.EncodeToString([]byte(s)))
}

// record: c as the fixture holds it; order is the order the fields are written in (not sorted).
func record(c *certificates.Certificate, order []string) cert {
	if err := c.Verify(context.Background()); err != nil {
		panic(fmt.Errorf("go-sdk does not verify its own certificate: %w", err))
	}
	fs := make([]field, 0, len(order))
	for _, n := range order {
		fs = append(fs, field{n, string(c.Fields[wallet.CertificateFieldNameUnder50Bytes(n)])})
	}
	unsigned := must(c.ToBinary(false))
	full := must(c.ToBinary(true))
	return cert{string(c.Type), string(c.SerialNumber), hex.EncodeToString(c.Subject.Compressed()),
		hex.EncodeToString(c.Certifier.Compressed()), c.RevocationOutpoint.String(), fs,
		hex.EncodeToString(c.Signature), hex.EncodeToString(unsigned), hex.EncodeToString(full)}
}

// issue: a certificate issued for the subject by go-sdk's IssueCertificateForSubject, with the
// field keys the subject decrypts from its keyring.
func issue(name, certType, serialNumber string, outpoint *transaction.Outpoint, plain [][2]string) issued {
	ctx := context.Background()
	certifier := must(wallet.NewCompletedProtoWallet(priv(certifierHex)))
	subjectWallet := must(wallet.NewCompletedProtoWallet(priv(subjectHex)))
	subject := priv(subjectHex).PubKey()
	m := map[string]string{}
	order := []string{}
	for _, f := range plain {
		m[f[0]] = f[1]
		order = append(order, f[0])
	}
	mc := must(certificates.IssueCertificateForSubject(ctx, certifier,
		wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: subject}, m, certType,
		func(string) (*transaction.Outpoint, error) { return outpoint, nil }, serialNumber))
	fs := []holderField{}
	for _, f := range plain {
		n := wallet.CertificateFieldNameUnder50Bytes(f[0])
		ring := string(mc.MasterKeyring[n])
		protocol, keyID := certificates.GetCertificateEncryptionDetails(f[0], "")
		key := must(subjectWallet.Decrypt(ctx, wallet.DecryptArgs{EncryptionArgs: wallet.EncryptionArgs{
			ProtocolID: protocol, KeyID: keyID,
			Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: priv(certifierHex).PubKey()}},
			Ciphertext: must(base64.StdEncoding.DecodeString(ring))}, ""))
		value := must(ec.NewSymmetricKey(key.Plaintext).Decrypt(must(base64.StdEncoding.DecodeString(string(mc.Fields[n])))))
		if string(value) != f[1] {
			panic("a field does not decrypt to its plaintext")
		}
		fs = append(fs, holderField{f[0], f[1], hex.EncodeToString(key.Plaintext), ring})
	}
	return issued{name, certifierHex, subjectHex, record(&mc.Certificate, order), fs}
}

// sign: a certificate with the fields given as they are written (base64 text), signed by go-sdk's
// Certificate.Sign.
func sign(name, certType, serialNumber string, outpoint *transaction.Outpoint, fields [][2]string) signed {
	certifier := must(wallet.NewCompletedProtoWallet(priv(certifierHex)))
	fs := map[wallet.CertificateFieldNameUnder50Bytes]wallet.StringBase64{}
	order := []string{}
	for _, f := range fields {
		fs[wallet.CertificateFieldNameUnder50Bytes(f[0])] = wallet.StringBase64(f[1])
		order = append(order, f[0])
	}
	c := certificates.NewCertificate(wallet.StringBase64(certType), wallet.StringBase64(serialNumber),
		*priv(subjectHex).PubKey(), *priv(certifierHex).PubKey(), outpoint, fs, nil)
	if err := c.Sign(context.Background(), certifier); err != nil {
		panic(err)
	}
	return signed{name, certifierHex, record(c, order)}
}

func main() {
	none := &transaction.Outpoint{}
	spent := must(transaction.OutpointFromString("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b.7"))
	d := doc{
		Issued: []issued{
			issue("handle", handleType, serial(1), none, [][2]string{{"handle", "alice"}, {"domain", "1sat.app"}}),
			issue("three fields and an outpoint", otherType, serial(64), spent,
				[][2]string{{"zeta", "last"}, {"Alpha", "upper case sorts first"}, {"mid", ""}}),
		},
		Signed: []signed{
			sign("handle, plaintext fields", handleType, serial(1), none,
				[][2]string{{"handle", string(b64("alice"))}, {"domain", string(b64("1sat.app"))}}),
			sign("no fields", otherType, serial(128), spent, nil),
			sign("a long field value", otherType, serial(200), none,
				[][2]string{{"blob", string(b64(string(make([]byte, 300))))}, {"b", string(b64("x"))}}),
		},
	}
	out := must(json.MarshalIndent(d, "", "  "))
	os.Stdout.Write(append(out, '\n'))
}
