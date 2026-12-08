// Command node-vectors records the node's verdict for every case in
// tests/data/node_cases.json and writes tests/data/node_vectors.json.
//
// The node is bitcoin-sv as BDK ships it through gobdk (see go.mod); each
// result is TxValidator.VerifyScriptWithCustomFlags(EF tx, coin heights,
// spend height, consensus=true, [word per input]). It needs cgo and gobdk's
// native library; from the repository root:
//
//	cd tools/node-vectors && go run . ../../tests/data/node_cases.json ../../tests/data/node_vectors.json
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/bdk"
)

// The versions the header records; keep them equal to go.mod's gobdk and the
// bitcoin-sv release that gobdk version is built from.
const (
	gobdkVersion     = "v1.4.0"
	bitcoinSVVersion = "v1.2.3"
)

type caseFile struct {
	Comment []string   `json:"comment"`
	Cases   []nodeCase `json:"cases"`
}

type nodeCase struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Source      string   `json:"source"`
	Heavy       bool     `json:"heavy,omitempty"`
	Tx          string   `json:"tx"`
	Locks       []string `json:"locks"`
	Sats        []uint64 `json:"sats"`
	CoinHeights []int32  `json:"coinHeights"`
	Spend       int32    `json:"spend"`
	Words       []string `json:"words"`
}

type result struct {
	Word      string `json:"word"`
	Valid     bool   `json:"valid"`
	NodeError string `json:"nodeError,omitempty"`
}

// vector holds the node's results for the case with the same id, in the
// case file's order.
type vector struct {
	ID      string   `json:"id"`
	Results []result `json:"results"`
}

type vectorFile struct {
	Comment []string `json:"comment"`
	Node    string   `json:"node"`
	Vectors []vector `json:"vectors"`
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: node-vectors <node_cases.json> <node_vectors.json>")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(inPath, outPath string) error {
	raw, err := os.ReadFile(inPath)
	if err != nil {
		return err
	}
	var in caseFile
	if err := json.Unmarshal(raw, &in); err != nil {
		return err
	}
	validator, err := bdk.NewValidator("main")
	if err != nil {
		return err
	}

	out := vectorFile{
		Comment: []string{
			"The node's verdict for every case in node_cases.json, in its order; written by tools/node-vectors, do not edit.",
			"valid/nodeError: TxValidator.VerifyScriptWithCustomFlags(EF tx, coinHeights, spend, consensus=true, [word per input]).",
		},
		Node: "gobdk " + gobdkVersion + " = bitcoin-sv " + bitcoinSVVersion,
	}
	for _, c := range in.Cases {
		v := vector{ID: c.ID}
		for _, w := range c.Words {
			word, err := strconv.ParseUint(w, 0, 32)
			if err != nil {
				return fmt.Errorf("%s: word %q: %w", c.ID, w, err)
			}
			tx, err := spendingTx(c)
			if err != nil {
				return fmt.Errorf("%s: %w", c.ID, err)
			}
			words := make([]uint32, len(tx.Inputs))
			for i := range words {
				words[i] = uint32(word)
			}
			nodeErr := validator.VerifyScriptWithCustomFlags(tx, c.CoinHeights, c.Spend, true, words)
			r := result{Word: w, Valid: nodeErr == nil}
			if nodeErr != nil {
				r.NodeError = nodeErr.Error()
			}
			v.Results = append(v.Results, r)
		}
		out.Vectors = append(out.Vectors, v)
	}

	encoded, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, append(encoded, '\n'), 0o644)
}

func spendingTx(c nodeCase) (*transaction.Transaction, error) {
	tx, err := transaction.NewTransactionFromHex(c.Tx)
	if err != nil {
		return nil, err
	}
	if len(c.Locks) != len(tx.Inputs) || len(c.Sats) != len(tx.Inputs) || len(c.CoinHeights) != len(tx.Inputs) {
		return nil, fmt.Errorf("locks, sats and coinHeights need one entry per input (%d)", len(tx.Inputs))
	}
	for i, in := range tx.Inputs {
		lock, err := hex.DecodeString(c.Locks[i])
		if err != nil {
			return nil, err
		}
		in.SetSourceTxOutput(&transaction.TransactionOutput{LockingScript: script.NewFromBytes(lock), Satoshis: c.Sats[i]})
	}
	return tx, nil
}
