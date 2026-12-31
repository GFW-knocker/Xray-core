package masque

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"sync"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/protocol"
	"google.golang.org/protobuf/proto"
)

// MarshalPublicKey is the form of a key that ParsePublicKey reads.
func MarshalPublicKey(key *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", errors.New("failed to encode the public key").Base(err)
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

// ParsePublicKey reads a client's public key, base64 or PEM of its
// SubjectPublicKeyInfo, and returns the hash that the client is known by.
func ParsePublicKey(text string) ([sha256.Size]byte, error) {
	var der []byte
	if block, _ := pem.Decode([]byte(text)); block != nil {
		if block.Type != "PUBLIC KEY" {
			return [sha256.Size]byte{}, errors.New("public key PEM is of type ", block.Type, `, want "PUBLIC KEY"`)
		}
		der = block.Bytes
	} else {
		var err error
		if der, err = base64.StdEncoding.DecodeString(strings.TrimSpace(text)); err != nil {
			return [sha256.Size]byte{}, errors.New("public key is neither PEM nor base64").Base(err)
		}
	}

	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return [sha256.Size]byte{}, errors.New("failed to parse the public key").Base(err)
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return [sha256.Size]byte{}, errors.New("public key is not a P-256 key")
	}
	// Encoded again, as that is how it is in the certificate of the client.
	if der, err = x509.MarshalPKIXPublicKey(key); err != nil {
		return [sha256.Size]byte{}, errors.New("failed to encode the public key").Base(err)
	}
	return sha256.Sum256(der), nil
}

// AsAccount implements protocol.AsAccount.
func (a *Account) AsAccount() (protocol.Account, error) {
	hash, err := ParsePublicKey(a.PublicKey)
	if err != nil {
		return nil, err
	}
	return &MemoryAccount{PublicKey: a.PublicKey, hash: hash}, nil
}

// MemoryAccount is a client of the inbound.
type MemoryAccount struct {
	PublicKey string

	hash [sha256.Size]byte
	// ctx lasts as long as the client is allowed in.
	ctx    context.Context
	cancel context.CancelFunc
}

// Equals implements protocol.Account.
func (a *MemoryAccount) Equals(other protocol.Account) bool {
	b, ok := other.(*MemoryAccount)
	return ok && a.hash == b.hash
}

// ToProto implements protocol.Account.
func (a *MemoryAccount) ToProto() proto.Message {
	return &Account{PublicKey: a.PublicKey}
}

// userList is who may open a tunnel.
type userList struct {
	ctx context.Context

	mu      sync.RWMutex
	byKey   map[[sha256.Size]byte]*protocol.MemoryUser
	byEmail map[string]*protocol.MemoryUser
}

func newUserList(ctx context.Context) *userList {
	return &userList{
		ctx:     ctx,
		byKey:   make(map[[sha256.Size]byte]*protocol.MemoryUser),
		byEmail: make(map[string]*protocol.MemoryUser),
	}
}

func (l *userList) add(user *protocol.MemoryUser) error {
	account, ok := user.Account.(*MemoryAccount)
	if !ok {
		return errors.New("not a MASQUE account")
	}
	email := strings.ToLower(user.Email)

	l.mu.Lock()
	defer l.mu.Unlock()
	if email != "" && l.byEmail[email] != nil {
		return errors.New("User ", user.Email, " already exists.")
	}
	if other := l.byKey[account.hash]; other != nil {
		return errors.New("the public key of ", user.Email, " is already that of ", other.Email)
	}
	account.ctx, account.cancel = context.WithCancel(l.ctx)
	l.byKey[account.hash] = user
	if email != "" {
		l.byEmail[email] = user
	}
	return nil
}

func (l *userList) remove(email string) error {
	if email == "" {
		return errors.New("Email must not be empty.")
	}
	email = strings.ToLower(email)

	l.mu.Lock()
	defer l.mu.Unlock()
	user := l.byEmail[email]
	if user == nil {
		return errors.New("User ", email, " not found.")
	}
	account := user.Account.(*MemoryAccount)
	delete(l.byEmail, email)
	delete(l.byKey, account.hash)
	account.cancel()
	return nil
}

func (l *userList) get(key [sha256.Size]byte) *protocol.MemoryUser {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.byKey[key]
}

func (l *userList) getByEmail(email string) *protocol.MemoryUser {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.byEmail[strings.ToLower(email)]
}

func (l *userList) all() []*protocol.MemoryUser {
	l.mu.RLock()
	defer l.mu.RUnlock()
	users := make([]*protocol.MemoryUser, 0, len(l.byKey))
	for _, user := range l.byKey {
		users = append(users, user)
	}
	return users
}

func (l *userList) count() int64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return int64(len(l.byKey))
}
