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

	"filippo.io/age/plugin"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	lughFlagMLKEM768X25519 agent.SignatureFlags = 0x20000000
	envLughSock                                 = "AGE_LUGH_SOCK"
)

var errKeyMismatch = errors.New("lugh socket key does not match pinned identity")

type lughKey struct {
	Key       *agent.Key
	Hash      [32]byte
	Recipient string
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
	foundHybrid := false
	for _, key := range keys {
		if key.Format != mlkem768X25519Name {
			continue
		}
		foundHybrid = true
		if wantHash == nil && match != nil {
			return nil, errors.New("multiple mlkem768x25519 keys on lugh socket; pin an identity")
		}
		sum := sha256.Sum256(key.Blob)
		if wantHash != nil && sum != *wantHash {
			continue
		}
		match, hash = key, sum
		if wantHash != nil {
			break
		}
	}
	if match == nil {
		if foundHybrid {
			return nil, errKeyMismatch
		}
		if len(keys) == 0 {
			return nil, errors.New("lugh socket has no keys; expected mlkem768x25519")
		}
		types := make([]string, 0, len(keys))
		for _, key := range keys {
			types = append(types, key.Format)
		}
		return nil, fmt.Errorf("lugh socket has no mlkem768x25519 key; found key types: %s", strings.Join(types, ", "))
	}
	recipient, err := parseLughPublicKey(match.Blob)
	if err != nil {
		return nil, fmt.Errorf("invalid lugh socket public key: %w", err)
	}
	return &lughKey{Key: match, Hash: hash, Recipient: recipient}, nil
}

func (c *lughClient) Decapsulate(key *agent.Key, enc []byte) ([]byte, error) {
	if key == nil {
		return nil, errors.New("missing lugh key")
	}
	if len(enc) != mlkem768X25519EncSize {
		return nil, fmt.Errorf("invalid encapsulated key length %d", len(enc))
	}
	if err := c.conn.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("clear lugh socket deadline: %w", err)
	}
	sig, err := c.agent.SignWithFlags(key, enc, lughFlagMLKEM768X25519)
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
	if sig.Format != mlkem768X25519Name || len(sig.Rest) != 0 || len(sig.Blob) != mlkem768X25519SecretSize {
		clear(sig.Blob)
		clear(sig.Rest)
		return nil, errors.New("invalid lugh decapsulation result")
	}
	return sig.Blob, nil
}

func parseLughPublicKey(blob []byte) (string, error) {
	var wire struct {
		Type string
		Key  []byte
	}
	if err := ssh.Unmarshal(blob, &wire); err != nil {
		return "", fmt.Errorf("invalid SSH public key encoding: %w", err)
	}
	if !bytes.Equal(ssh.Marshal(wire), blob) {
		return "", errors.New("non-canonical SSH public key encoding")
	}
	if wire.Type != mlkem768X25519Name {
		return "", fmt.Errorf("unexpected SSH public key type %q", wire.Type)
	}
	if len(wire.Key) != mlkem.EncapsulationKeySize768+32 {
		return "", fmt.Errorf("invalid hybrid public key length %d", len(wire.Key))
	}
	pq, err := mlkem.NewEncapsulationKey768(wire.Key[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return "", fmt.Errorf("invalid ML-KEM-768 public key: %w", err)
	}
	xBytes := wire.Key[mlkem.EncapsulationKeySize768:]
	xPub, err := ecdh.X25519().NewPublicKey(xBytes)
	if err != nil {
		return "", fmt.Errorf("invalid X25519 public key: %w", err)
	}
	var zero [32]byte
	if subtle.ConstantTimeCompare(xBytes, zero[:]) == 1 {
		return "", errors.New("invalid all-zero X25519 public key")
	}
	return plugin.EncodeHybridRecipient(pq, xPub)
}
