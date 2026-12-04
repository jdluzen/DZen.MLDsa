package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/schemes"
)

type request struct {
	Set       string `json:"set"`
	Seed      string `json:"seed"`
	Message   string `json:"message"`
	Context   string `json:"context"`
	Signature string `json:"signature"`
}

type response struct {
	PublicKey string `json:"publicKey"`
	Signature string `json:"signature"`
	Verified  bool   `json:"verified"`
}

func decode(value, name string) ([]byte, error) {
	data, err := hex.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return data, nil
}

func run() error {
	var input request
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		return err
	}
	scheme := schemes.ByName(input.Set)
	if scheme == nil || !scheme.SupportsContext() {
		return fmt.Errorf("unsupported ML-DSA parameter set %q", input.Set)
	}
	seed, err := decode(input.Seed, "seed")
	if err != nil {
		return err
	}
	message, err := decode(input.Message, "message")
	if err != nil {
		return err
	}
	context, err := decode(input.Context, "context")
	if err != nil {
		return err
	}
	csharpSignature, err := decode(input.Signature, "signature")
	if err != nil {
		return err
	}
	if len(seed) != scheme.SeedSize() || len(context) > 255 {
		return fmt.Errorf("invalid seed or context length")
	}

	publicKey, privateKey := scheme.DeriveKey(seed)
	publicEncoding, err := publicKey.MarshalBinary()
	if err != nil {
		return err
	}
	opts := &sign.SignatureOpts{Context: string(context)}
	return json.NewEncoder(os.Stdout).Encode(response{
		PublicKey: hex.EncodeToString(publicEncoding),
		Signature: hex.EncodeToString(scheme.Sign(privateKey, message, opts)),
		Verified:  scheme.Verify(publicKey, message, csharpSignature, opts),
	})
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
