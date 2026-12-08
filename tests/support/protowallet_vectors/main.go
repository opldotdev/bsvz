// Command protowallet_vectors writes src/wallet/fixtures/protowallet_vectors.json: go-sdk ProtoWallet
// answers for the cases the shared BRC-100 conformance corpus does not cover, the reference for
// src/wallet/vectors.zig.
//
//	go run . > ../../../src/wallet/fixtures/protowallet_vectors.json
//
// Covered: the identity key; getPublicKey for counterparty self, anyone and another key, each with
// forSelf false and true, from the anyone wallet and from a key's wallet; createSignature and
// verifySignature of a signature made to anyone and of one made to a key; and, to another key,
// createHmac, encrypt (the recipient decrypts), revealCounterpartyKeyLinkage and
// revealSpecificKeyLinkage (the verifier decrypts; the linkage is also computed here from the keys).
// Keys and data are fixed. Signatures (RFC 6979) and HMACs are the same on every run; ciphertexts,
// the revelation time and the linkage proof are not, and the reader decrypts and verifies them.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
)

type protocol struct {
	SecurityLevel int    `json:"security_level"`
	Name          string `json:"name"`
}

type publicKey struct {
	// "self", "anyone" or a compressed public key in hex.
	Counterparty string `json:"counterparty"`
	ForSelf      bool   `json:"for_self"`
	PublicKey    string `json:"public_key_hex"`
}

type walletKeys struct {
	// "anyone" or a root private key in hex.
	Wallet      string      `json:"wallet"`
	IdentityKey string      `json:"identity_key_hex"`
	PublicKeys  []publicKey `json:"public_keys"`
}

type signature struct {
	Case string `json:"case"`
	// The signer's root private key in hex and the counterparty it signed to ("anyone" or a key).
	SignerRoot         string `json:"signer_root_hex"`
	SignerCounterparty string `json:"signer_counterparty"`
	Data               string `json:"data_hex"`
	Signature          string `json:"signature_hex"`
	// The verifying wallet ("anyone" or a root private key in hex); it verifies with the signer's
	// identity key as counterparty, forSelf false.
	Verifier     string `json:"verifier"`
	Counterparty string `json:"counterparty_hex"`
}

// createHmac by the signer to the counterparty.
type hmacCase struct {
	SignerRoot   string `json:"signer_root_hex"`
	Counterparty string `json:"counterparty_hex"`
	Data         string `json:"data_hex"`
	HMAC         string `json:"hmac_hex"`
}

// encrypt by the sender to the recipient; the recipient decrypts with the sender as counterparty.
type cipherCase struct {
	SenderRoot    string `json:"sender_root_hex"`
	RecipientRoot string `json:"recipient_root_hex"`
	Plaintext     string `json:"plaintext_hex"`
	Ciphertext    string `json:"ciphertext_hex"`
}

// A key linkage revelation by the prover about the counterparty, encrypted for the verifier.
// Linkage is what the verifier decrypts: root·counterparty compressed (counterparty), or
// HMAC-SHA256(that, invoice) (specific). Proof is the counterparty revelation's R ‖ S' ‖ z.
type linkageCase struct {
	ProverRoot            string `json:"prover_root_hex"`
	Counterparty          string `json:"counterparty_hex"`
	VerifierRoot          string `json:"verifier_root_hex"`
	RevelationTime        string `json:"revelation_time,omitempty"`
	EncryptedLinkage      string `json:"encrypted_linkage_hex"`
	EncryptedLinkageProof string `json:"encrypted_linkage_proof_hex"`
	Linkage               string `json:"linkage_hex"`
}

type doc struct {
	Protocol            protocol     `json:"protocol"`
	KeyID               string       `json:"key_id"`
	Wallets             []walletKeys `json:"wallets"`
	Signatures          []signature  `json:"signatures"`
	HMAC                hmacCase     `json:"hmac"`
	Ciphertext          cipherCase   `json:"ciphertext"`
	CounterpartyLinkage linkageCase  `json:"counterparty_linkage"`
	SpecificLinkage     linkageCase  `json:"specific_linkage"`
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func key(b byte) *ec.PrivateKey {
	k, _ := ec.PrivateKeyFromBytes([]byte{b})
	return k
}

func rootHex(k *ec.PrivateKey) string { return hex.EncodeToString(k.Serialize()) }

func protoWallet(k *ec.PrivateKey) *wallet.ProtoWallet {
	if k == nil {
		return must(wallet.NewProtoWallet(wallet.ProtoWalletArgs{Type: wallet.ProtoWalletArgsTypeAnyone}))
	}
	return must(wallet.NewProtoWallet(wallet.ProtoWalletArgs{Type: wallet.ProtoWalletArgsTypePrivateKey, PrivateKey: k}))
}

func main() {
	ctx := context.Background()
	p := wallet.Protocol{SecurityLevel: 2, Protocol: "tests"}
	keyID := "4"
	other := key(69).PubKey()
	counterparties := []struct {
		name string
		c    wallet.Counterparty
	}{
		{"self", wallet.Counterparty{Type: wallet.CounterpartyTypeSelf}},
		{"anyone", wallet.Counterparty{Type: wallet.CounterpartyTypeAnyone}},
		{other.ToDERHex(), wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: other}},
	}

	d := doc{Protocol: protocol{int(p.SecurityLevel), p.Protocol}, KeyID: keyID}
	for _, root := range []*ec.PrivateKey{nil, key(42)} {
		w := protoWallet(root)
		name := "anyone"
		if root != nil {
			name = rootHex(root)
		}
		identity := must(w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, ""))
		wk := walletKeys{Wallet: name, IdentityKey: identity.PublicKey.ToDERHex()}
		for _, cp := range counterparties {
			for _, forSelf := range []bool{false, true} {
				fs := forSelf
				r := must(w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{
					EncryptionArgs: wallet.EncryptionArgs{ProtocolID: p, KeyID: keyID, Counterparty: cp.c},
					ForSelf:        &fs,
				}, ""))
				wk.PublicKeys = append(wk.PublicKeys, publicKey{cp.name, forSelf, r.PublicKey.ToDERHex()})
			}
		}
		d.Wallets = append(d.Wallets, wk)
	}

	// A key's wallet signs to anyone (the anyone wallet verifies) and to another key (that key's
	// wallet verifies).
	signer := key(69)
	data := []byte{1, 2, 3}
	for _, c := range []struct {
		name     string
		to       wallet.Counterparty
		toName   string
		verifier *ec.PrivateKey
	}{
		{"signed to anyone, verified by the anyone wallet", wallet.Counterparty{Type: wallet.CounterpartyTypeAnyone}, "anyone", nil},
		{"signed to a key, verified by that key's wallet", wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: key(42).PubKey()}, key(42).PubKey().ToDERHex(), key(42)},
	} {
		sig := must(protoWallet(signer).CreateSignature(ctx, wallet.CreateSignatureArgs{
			EncryptionArgs: wallet.EncryptionArgs{ProtocolID: p, KeyID: keyID, Counterparty: c.to},
			Data:           data,
		}, ""))
		verifier := "anyone"
		if c.verifier != nil {
			verifier = rootHex(c.verifier)
		}
		if _, err := protoWallet(c.verifier).VerifySignature(ctx, wallet.VerifySignatureArgs{
			EncryptionArgs: wallet.EncryptionArgs{ProtocolID: p, KeyID: keyID,
				Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: signer.PubKey()}},
			Data:      data,
			Signature: sig.Signature,
		}, ""); err != nil {
			panic(fmt.Errorf("go-sdk does not verify its own signature: %w", err))
		}
		d.Signatures = append(d.Signatures, signature{c.name, rootHex(signer), c.toName, hex.EncodeToString(data),
			hex.EncodeToString(sig.Signature.Serialize()), verifier, signer.PubKey().ToDERHex()})
	}

	// To another key: k69 to k42; the reveals are for verifier k7.
	sender, recipient, verifierKey := key(69), key(42), key(7)
	toRecipient := wallet.EncryptionArgs{ProtocolID: p, KeyID: keyID,
		Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: recipient.PubKey()}}
	fromSender := wallet.EncryptionArgs{ProtocolID: p, KeyID: keyID,
		Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: sender.PubKey()}}

	mac := must(protoWallet(sender).CreateHMAC(ctx, wallet.CreateHMACArgs{EncryptionArgs: toRecipient, Data: data}, ""))
	if _, err := protoWallet(recipient).VerifyHMAC(ctx, wallet.VerifyHMACArgs{EncryptionArgs: fromSender, Data: data, HMAC: mac.HMAC}, ""); err != nil {
		panic(fmt.Errorf("go-sdk does not verify its own HMAC: %w", err))
	}
	d.HMAC = hmacCase{rootHex(sender), recipient.PubKey().ToDERHex(), hex.EncodeToString(data), hex.EncodeToString(mac.HMAC[:])}

	plaintext := []byte("bsvz ProtoWallet to another key")
	ct := must(protoWallet(sender).Encrypt(ctx, wallet.EncryptArgs{EncryptionArgs: toRecipient, Plaintext: plaintext}, ""))
	pt := must(protoWallet(recipient).Decrypt(ctx, wallet.DecryptArgs{EncryptionArgs: fromSender, Ciphertext: ct.Ciphertext}, ""))
	if !bytes.Equal(pt.Plaintext, plaintext) {
		panic("go-sdk does not decrypt its own ciphertext")
	}
	d.Ciphertext = cipherCase{rootHex(sender), rootHex(recipient), hex.EncodeToString(plaintext), hex.EncodeToString(ct.Ciphertext)}

	shared := must(sender.DeriveSharedSecret(recipient.PubKey())).Compressed()
	cl := must(protoWallet(sender).RevealCounterpartyKeyLinkage(ctx, wallet.RevealCounterpartyKeyLinkageArgs{
		Counterparty: recipient.PubKey(), Verifier: verifierKey.PubKey()}, ""))
	revelation := wallet.EncryptionArgs{ProtocolID: wallet.Protocol{SecurityLevel: 2, Protocol: "counterparty linkage revelation"},
		KeyID: cl.RevelationTime, Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: sender.PubKey()}}
	got := must(protoWallet(verifierKey).Decrypt(ctx, wallet.DecryptArgs{EncryptionArgs: revelation, Ciphertext: cl.EncryptedLinkage}, ""))
	if !bytes.Equal(got.Plaintext, shared) {
		panic("go-sdk's counterparty linkage is not root·counterparty")
	}
	d.CounterpartyLinkage = linkageCase{rootHex(sender), recipient.PubKey().ToDERHex(), rootHex(verifierKey), cl.RevelationTime,
		hex.EncodeToString(cl.EncryptedLinkage), hex.EncodeToString(cl.EncryptedLinkageProof), hex.EncodeToString(shared)}

	h := hmac.New(sha256.New, shared)
	h.Write([]byte(fmt.Sprintf("%d-%s-%s", p.SecurityLevel, p.Protocol, keyID)))
	specific := h.Sum(nil)
	sl := must(protoWallet(sender).RevealSpecificKeyLinkage(ctx, wallet.RevealSpecificKeyLinkageArgs{
		Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: recipient.PubKey()},
		Verifier:     verifierKey.PubKey(), ProtocolID: p, KeyID: keyID}, ""))
	specificRevelation := wallet.EncryptionArgs{ProtocolID: wallet.Protocol{SecurityLevel: 2,
		Protocol: fmt.Sprintf("specific linkage revelation %d %s", p.SecurityLevel, p.Protocol)},
		KeyID: keyID, Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: sender.PubKey()}}
	got = must(protoWallet(verifierKey).Decrypt(ctx, wallet.DecryptArgs{EncryptionArgs: specificRevelation, Ciphertext: sl.EncryptedLinkage}, ""))
	if !bytes.Equal(got.Plaintext, specific) {
		panic("go-sdk's specific linkage is not HMAC(root·counterparty, invoice)")
	}
	d.SpecificLinkage = linkageCase{rootHex(sender), recipient.PubKey().ToDERHex(), rootHex(verifierKey), "",
		hex.EncodeToString(sl.EncryptedLinkage), hex.EncodeToString(sl.EncryptedLinkageProof), hex.EncodeToString(specific)}

	out := must(json.MarshalIndent(d, "", "  "))
	os.Stdout.Write(append(out, '\n'))
}
