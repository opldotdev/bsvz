// Command protowallet_vectors writes src/wallet/fixtures/protowallet_vectors.json: go-sdk ProtoWallet
// answers for the cases the shared BRC-100 conformance corpus does not cover, the reference for
// src/wallet/vectors.zig.
//
//	go run . > ../../../src/wallet/fixtures/protowallet_vectors.json
//
// Covered: the identity key; getPublicKey for counterparty self, anyone and another key, each with
// forSelf false and true, from the anyone wallet and from a key's wallet; verifySignature of a
// signature made to anyone and of one made to a key. Keys and data are fixed, and go-sdk's
// createSignature is RFC 6979, so every run gives the same file.
package main

import (
	"context"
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

type doc struct {
	Protocol   protocol     `json:"protocol"`
	KeyID      string       `json:"key_id"`
	Wallets    []walletKeys `json:"wallets"`
	Signatures []signature  `json:"signatures"`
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

	out := must(json.MarshalIndent(d, "", "  "))
	os.Stdout.Write(append(out, '\n'))
}
