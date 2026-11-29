package main

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/auth"
	"github.com/pw0rld/agbridge/internal/e2e"
)

// newKeygenCmd generates key material for agbridge configs.
//
//	--type secret (default): random 32-byte secret + sha256 hash for api_key /
//	  registration_token slots (paired with gateway.yaml hash slots).
//	--type noise: X25519 keypair for Noise IK E2E. When --out is set, the
//	  private key is written with 0600 permissions and NOT echoed to stdout
//	  unless --print-private is explicitly passed.
func newKeygenCmd() *cobra.Command {
	var (
		keyType      string
		outPath      string
		printPrivate bool
	)
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate a secret+hash or an X25519 keypair for agbridge configs",
		RunE: func(cmd *cobra.Command, args []string) error {
			switch keyType {
			case "", "secret":
				return runKeygenSecret(cmd, g.json)
			case "noise":
				return runKeygenNoise(cmd, g.json, outPath, printPrivate)
			default:
				return cliError("bad_payload", fmt.Sprintf("--type %q not recognised (want secret|noise)", keyType), false)
			}
		},
	}
	cmd.Flags().StringVar(&keyType, "type", "secret", "key kind to generate: secret | noise")
	cmd.Flags().StringVar(&outPath, "out", "", "(noise only) path to write the 32-byte private key with 0600 perms")
	cmd.Flags().BoolVar(&printPrivate, "print-private", false, "(noise only) echo private_b64 to stdout even when --out is set")
	return cmd
}

func runKeygenSecret(cmd *cobra.Command, emitJSON bool) error {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Errorf("rand: %w", err)
	}
	secret := base64.StdEncoding.EncodeToString(raw[:])
	hash := "sha256:" + auth.SHA256Hex([]byte(secret))
	if emitJSON {
		printJSON(cmd.OutOrStdout(), map[string]any{
			"type":   "secret",
			"secret": secret,
			"hash":   hash,
		})
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "secret: %s\nhash:   %s\n", secret, hash)
	return nil
}

func runKeygenNoise(cmd *cobra.Command, emitJSON bool, outPath string, printPrivate bool) error {
	sk, err := e2e.GenerateStatic()
	if err != nil {
		return fmt.Errorf("noise keygen: %w", err)
	}
	pubB64 := sk.PubBase64()
	privB64 := base64.StdEncoding.EncodeToString(sk.RawPriv())

	if outPath != "" {
		if err := sk.Save(outPath); err != nil {
			return fmt.Errorf("save noise key %q: %w", outPath, err)
		}
	}

	showPriv := outPath == "" || printPrivate

	if emitJSON {
		out := map[string]any{
			"type":       "noise",
			"public_b64": pubB64,
		}
		if showPriv {
			out["private_b64"] = privB64
		}
		if outPath != "" {
			out["saved_to"] = outPath
		}
		printJSON(cmd.OutOrStdout(), out)
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "type:        noise (X25519)\n")
	if showPriv {
		fmt.Fprintf(cmd.OutOrStdout(), "private_b64: %s\n", privB64)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "public_b64:  %s\n", pubB64)
	if outPath != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "saved_to:    %s (mode 0600)\n", outPath)
	}
	return nil
}
