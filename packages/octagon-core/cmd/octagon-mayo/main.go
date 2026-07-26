// Command octagon-mayo is a thin local IPC wrapper around maceip/tamayo MAYO
// post-quantum signatures for Octagon artifact attestation.
package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/maceip/tamayo/mayo"
)

type keypairOut struct {
	Algorithm     string `json:"algorithm"`
	PublicKeyB64  string `json:"public_key_b64"`
	PrivateKeyB64 string `json:"private_key_b64"`
}

type signOut struct {
	Algorithm     string `json:"algorithm"`
	MessageSHA256 string `json:"message_sha256,omitempty"`
	SignatureB64  string `json:"signature_b64"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: octagon-mayo <keygen|sign|verify>")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "sign":
		err = cmdSign(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "octagon-mayo:", err)
		os.Exit(1)
	}
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cpk, csk, err := mayo.Mayo1.KeyGen(rand.Reader)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(keypairOut{
		Algorithm:     mayo.Mayo1.Name,
		PublicKeyB64:  base64.StdEncoding.EncodeToString(cpk),
		PrivateKeyB64: base64.StdEncoding.EncodeToString(csk),
	})
}

func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	privB64 := fs.String("private-key-b64", "", "compact secret key (base64)")
	msgB64 := fs.String("message-b64", "", "message bytes (base64); if empty, read stdin")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *privB64 == "" {
		return fmt.Errorf("-private-key-b64 is required")
	}
	csk, err := base64.StdEncoding.DecodeString(*privB64)
	if err != nil {
		return err
	}
	var msg []byte
	if *msgB64 != "" {
		msg, err = base64.StdEncoding.DecodeString(*msgB64)
		if err != nil {
			return err
		}
	} else {
		msg, err = io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
	}
	randomizer := make([]byte, mayo.Mayo1.SaltBytes)
	if _, err := io.ReadFull(rand.Reader, randomizer); err != nil {
		return err
	}
	sig, err := mayo.Mayo1.Sign(msg, csk, randomizer)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(signOut{
		Algorithm:    mayo.Mayo1.Name,
		SignatureB64: base64.StdEncoding.EncodeToString(sig),
	})
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	pubB64 := fs.String("public-key-b64", "", "compact public key (base64)")
	sigB64 := fs.String("signature-b64", "", "signature (base64)")
	msgB64 := fs.String("message-b64", "", "message bytes (base64); if empty, read stdin")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pubB64 == "" || *sigB64 == "" {
		return fmt.Errorf("-public-key-b64 and -signature-b64 are required")
	}
	cpk, err := base64.StdEncoding.DecodeString(*pubB64)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(*sigB64)
	if err != nil {
		return err
	}
	var msg []byte
	if *msgB64 != "" {
		msg, err = base64.StdEncoding.DecodeString(*msgB64)
		if err != nil {
			return err
		}
	} else {
		msg, err = io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
	}
	ok := mayo.Mayo1.Verify(msg, sig, cpk)
	if !ok {
		os.Exit(1)
	}
	fmt.Println(`{"valid":true,"algorithm":"MAYO_1"}`)
	return nil
}
