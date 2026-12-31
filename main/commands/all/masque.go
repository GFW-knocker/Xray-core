package all

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"strings"

	"github.com/GFW-knocker/Xray-core/main/commands/base"
	"github.com/GFW-knocker/Xray-core/proxy/masque"
)

var cmdMasque = &base.Command{
	UsageLine: `{{.Exec}} masque [-i "private key (PEM)"]`,
	Short:     `Generate key pair for MASQUE`,
	Long: `
Generate a P-256 key pair for MASQUE. The server and every client have one each.

The server has its privateKey in the inbound, and clients have the Hash of it in
"pinnedPeerPublicKeySha256" of the outbound. A client has its privateKey in the
outbound, and the server has the publicKey of it in "clients" of the inbound.

Random: {{.Exec}} masque

From private key: {{.Exec}} masque -i "private key (PEM, line breaks may be \n)"
`,
}

func init() {
	cmdMasque.Run = executeMasque // break init loop
}

var inputMasque = cmdMasque.Flag.String("i", "", "")

func executeMasque(cmd *base.Command, args []string) {
	if err := masqueKeys(*inputMasque); err != nil {
		fmt.Fprintln(os.Stderr, err)
		base.SetExitStatus(1)
	}
}

func masqueKeys(text string) error {
	var key *ecdsa.PrivateKey
	var err error
	if text = strings.TrimSpace(strings.ReplaceAll(text, `\n`, "\n")); text != "" {
		key, err = masque.ParsePrivateKey(text)
	} else {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		return err
	}

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	// As it goes into a configuration, where a string has no line breaks.
	private, err := json.Marshal(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
	if err != nil {
		return err
	}
	public, err := masque.MarshalPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	hash, err := masque.ParsePublicKey(public)
	if err != nil {
		return err
	}
	fmt.Printf("PrivateKey: %s\nPublicKey: %s\nHash: %s\n", private, public, hex.EncodeToString(hash[:]))
	return nil
}
