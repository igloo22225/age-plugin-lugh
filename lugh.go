package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	lughFlagMLKEM768X25519 agent.SignatureFlags = 0x20000000
	lughFlagMLKEM768P256   agent.SignatureFlags = 0x08000000
	envLughSock                                 = "AGE_LUGH_SOCK"
)

var errKeyMismatch = errors.New("lugh socket key does not match pinned identity")

type kemSpec struct {
	kemID   uint16
	flag    agent.SignatureFlags
	pubSize int
	encSize int
}

func kemSpecByFormat(format string) (kemSpec, bool) {
	switch format {
	case mlkem768X25519Name:
		return kemSpec{
			kemID:   mlkem768X25519KEMID,
			flag:    lughFlagMLKEM768X25519,
			pubSize: mlkem768X25519PubSize,
			encSize: mlkem768X25519EncSize,
		}, true
	case mlkem768P256Name:
		return kemSpec{
			kemID:   mlkem768P256KEMID,
			flag:    lughFlagMLKEM768P256,
			pubSize: mlkem768P256PubSize,
			encSize: mlkem768P256EncSize,
		}, true
	default:
		return kemSpec{}, false
	}
}

type lughKey struct {
	Key       *agent.Key
	Hash      [32]byte
	Spec      kemSpec
	Recipient age.Recipient
	Encoded   string
}

type lughClient struct {
	conn  net.Conn
	agent agent.ExtendedAgent
}

func dialLugh(socketPath string) (*lughClient, error) {
	conn, err := net.DialTimeout("unix", socketPath, 3*time.Second)
	if err != nil {
		return nil, fmt.Errorf("connect to lugh socket: %w", err)
	}
	return &lughClient{conn: conn, agent: agent.NewClient(conn)}, nil
}

func (c *lughClient) Close() error {
	return c.conn.Close()
}

func (c *lughClient) FindKey(wantHash *[32]byte) (*lughKey, error) {
	if err := c.conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, fmt.Errorf("set lugh socket deadline: %w", err)
	}
	defer c.conn.SetDeadline(time.Time{})

	keys, err := c.agent.List()
	if err != nil {
		return nil, fmt.Errorf("list lugh socket keys: %w", err)
	}
	var match *agent.Key
	var hash [32]byte
	var spec kemSpec
	foundHybrid := false
	for _, key := range keys {
		candidate, ok := kemSpecByFormat(key.Format)
		if !ok {
			continue
		}
		foundHybrid = true
		if wantHash == nil && match != nil {
			return nil, errors.New("multiple supported hybrid KEM keys on lugh socket; pin an identity")
		}
		sum := sha256.Sum256(key.Blob)
		if wantHash != nil && sum != *wantHash {
			continue
		}
		match, hash, spec = key, sum, candidate
		if wantHash != nil {
			break
		}
	}
	if match == nil {
		if foundHybrid {
			return nil, errKeyMismatch
		}
		if len(keys) == 0 {
			return nil, errors.New("lugh socket has no keys; expected mlkem768x25519 or mlkem768p256")
		}
		types := make([]string, 0, len(keys))
		for _, key := range keys {
			types = append(types, key.Format)
		}
		return nil, fmt.Errorf("lugh socket has no mlkem768x25519 or mlkem768p256 key; found key types: %s", strings.Join(types, ", "))
	}
	recipient, encoded, err := parseLughPublicKey(match.Blob)
	if err != nil {
		return nil, fmt.Errorf("invalid lugh socket public key: %w", err)
	}
	return &lughKey{Key: match, Hash: hash, Spec: spec, Recipient: recipient, Encoded: encoded}, nil
}

func (c *lughClient) Decapsulate(key *agent.Key, enc []byte) ([]byte, error) {
	if key == nil {
		return nil, errors.New("missing lugh key")
	}
	format := key.Format
	spec, ok := kemSpecByFormat(format)
	if !ok {
		return nil, fmt.Errorf("unsupported lugh key format %q", format)
	}
	if len(enc) != spec.encSize {
		return nil, fmt.Errorf("invalid encapsulated key length %d", len(enc))
	}
	if err := c.conn.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("clear lugh socket deadline: %w", err)
	}
	sig, err := c.agent.SignWithFlags(key, enc, spec.flag)
	if err != nil {
		if sig != nil {
			clear(sig.Blob)
			clear(sig.Rest)
		}
		return nil, fmt.Errorf("lugh decapsulation failed: %w", err)
	}
	if sig == nil {
		return nil, errors.New("lugh returned no decapsulation result")
	}
	if sig.Format != format || len(sig.Rest) != 0 || len(sig.Blob) != hpkeSecretSize {
		clear(sig.Blob)
		clear(sig.Rest)
		return nil, errors.New("invalid lugh decapsulation result")
	}
	return sig.Blob, nil
}

func parseLughPublicKey(blob []byte) (age.Recipient, string, error) {
	var wire struct {
		Type string
		Key  []byte
	}
	if err := ssh.Unmarshal(blob, &wire); err != nil {
		return nil, "", fmt.Errorf("invalid SSH public key encoding: %w", err)
	}
	if !bytes.Equal(ssh.Marshal(wire), blob) {
		return nil, "", errors.New("non-canonical SSH public key encoding")
	}
	spec, ok := kemSpecByFormat(wire.Type)
	if !ok {
		return nil, "", fmt.Errorf("unexpected SSH public key type %q", wire.Type)
	}
	if len(wire.Key) != spec.pubSize {
		return nil, "", fmt.Errorf("invalid hybrid public key length %d", len(wire.Key))
	}
	pq, err := mlkem.NewEncapsulationKey768(wire.Key[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, "", fmt.Errorf("invalid ML-KEM-768 public key: %w", err)
	}
	if wire.Type == mlkem768P256Name {
		if _, err := ecdh.P256().NewPublicKey(wire.Key[mlkem.EncapsulationKeySize768:]); err != nil {
			return nil, "", fmt.Errorf("invalid P-256 public key: %w", err)
		}
		rec, err := tag.NewHybridRecipient(wire.Key)
		if err != nil {
			return nil, "", err
		}
		return rec, rec.String(), nil
	}

	xBytes := wire.Key[mlkem.EncapsulationKeySize768:]
	xPub, err := ecdh.X25519().NewPublicKey(xBytes)
	if err != nil {
		return nil, "", fmt.Errorf("invalid X25519 public key: %w", err)
	}
	var zero [32]byte
	if subtle.ConstantTimeCompare(xBytes, zero[:]) == 1 {
		return nil, "", errors.New("invalid all-zero X25519 public key")
	}
	encoded, err := plugin.EncodeHybridRecipient(pq, xPub)
	if err != nil {
		return nil, "", err
	}
	recipient, err := age.ParseHybridRecipient(encoded)
	if err != nil {
		return nil, "", err
	}
	return recipient, encoded, nil
}
