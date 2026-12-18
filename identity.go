package main

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"filippo.io/age"
	"filippo.io/age/tag"
)

const (
	pluginName      = "lugh"
	identityVersion = byte(1)
)

type identitySpec struct {
	HasHash bool
	Hash    [32]byte
	Socket  string
}

func validateIdentitySocketPath(socketPath string) error {
	if !utf8.ValidString(socketPath) {
		return errors.New("identity socket path is not valid UTF-8")
	}
	if strings.IndexByte(socketPath, 0) >= 0 {
		return errors.New("identity socket path contains a NUL byte")
	}
	if socketPath != "" && !filepath.IsAbs(socketPath) {
		return errors.New("identity socket path must be absolute")
	}
	return nil
}

func encodeIdentityPayload(hash [32]byte, socketPath string) ([]byte, error) {
	if err := validateIdentitySocketPath(socketPath); err != nil {
		return nil, err
	}
	return append(append([]byte{identityVersion}, hash[:]...), socketPath...), nil
}

func decodeIdentityPayload(data []byte) (identitySpec, error) {
	if len(data) == 0 {
		return identitySpec{}, nil
	}
	if len(data) < 1+sha256.Size {
		return identitySpec{}, errors.New("identity payload is too short")
	}
	if data[0] != identityVersion {
		return identitySpec{}, fmt.Errorf("unsupported identity version %d", data[0])
	}

	var spec identitySpec
	copy(spec.Hash[:], data[1:1+sha256.Size])
	spec.HasHash = true
	spec.Socket = string(data[1+sha256.Size:])
	if err := validateIdentitySocketPath(spec.Socket); err != nil {
		return identitySpec{}, err
	}
	return spec, nil
}

func resolveSocketPath(embedded string) (string, error) {
	socketPath := embedded
	if socketPath == "" {
		socketPath = os.Getenv(envLughSock)
	}
	if socketPath == "" {
		return "", fmt.Errorf("no lugh socket configured; set %s or provide a socket path", envLughSock)
	}
	if !filepath.IsAbs(socketPath) {
		return "", fmt.Errorf("lugh socket path %q must be absolute", socketPath)
	}
	return socketPath, nil
}

func decodeBase64Strict(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("base64 contains a newline")
	}
	return base64.RawStdEncoding.Strict().DecodeString(s)
}

type parsedStanza struct {
	keyFormat  string
	stanzaType string
	tag        []byte
	enc        []byte
	body       []byte
}

func parseMLKEM768X25519Stanza(s *age.Stanza) (parsedStanza, error) {
	if len(s.Args) != 1 {
		return parsedStanza{}, fmt.Errorf("invalid %s stanza: expected one argument", mlkem768X25519Name)
	}
	enc, err := decodeBase64Strict(s.Args[0])
	if err != nil {
		return parsedStanza{}, fmt.Errorf("invalid %s stanza encapsulation: %w", mlkem768X25519Name, err)
	}
	if len(enc) != mlkem768X25519EncSize {
		return parsedStanza{}, fmt.Errorf("invalid %s stanza encapsulation size: got %d, want %d", mlkem768X25519Name, len(enc), mlkem768X25519EncSize)
	}
	epk := enc[mlkem.CiphertextSize768:]
	if _, err := ecdh.X25519().NewPublicKey(epk); err != nil {
		return parsedStanza{}, fmt.Errorf("invalid %s stanza X25519 public key: %w", mlkem768X25519Name, err)
	}
	var zero [32]byte
	if subtle.ConstantTimeCompare(epk, zero[:]) == 1 {
		return parsedStanza{}, fmt.Errorf("invalid %s stanza: X25519 public key is zero", mlkem768X25519Name)
	}
	if len(s.Body) != hpkeBodySize {
		return parsedStanza{}, fmt.Errorf("invalid %s stanza body size: got %d, want %d", mlkem768X25519Name, len(s.Body), hpkeBodySize)
	}
	return parsedStanza{
		keyFormat:  mlkem768X25519Name,
		stanzaType: mlkem768X25519Name,
		enc:        enc,
		body:       s.Body,
	}, nil
}

func parseMLKEM768P256TagStanza(s *age.Stanza) (parsedStanza, error) {
	if len(s.Args) != 2 {
		return parsedStanza{}, fmt.Errorf("invalid %s stanza: expected two arguments", s.Type)
	}
	tagBytes, err := decodeBase64Strict(s.Args[0])
	if err != nil {
		return parsedStanza{}, fmt.Errorf("invalid %s stanza tag: %w", s.Type, err)
	}
	if len(tagBytes) != mlkem768P256TagSize {
		return parsedStanza{}, fmt.Errorf("invalid %s stanza tag size: got %d, want %d", s.Type, len(tagBytes), mlkem768P256TagSize)
	}
	enc, err := decodeBase64Strict(s.Args[1])
	if err != nil {
		return parsedStanza{}, fmt.Errorf("invalid %s stanza encapsulation: %w", s.Type, err)
	}
	if len(enc) != mlkem768P256EncSize {
		return parsedStanza{}, fmt.Errorf("invalid %s stanza encapsulation size: got %d, want %d", s.Type, len(enc), mlkem768P256EncSize)
	}
	if _, err := ecdh.P256().NewPublicKey(enc[mlkem.CiphertextSize768:]); err != nil {
		return parsedStanza{}, fmt.Errorf("invalid %s stanza P-256 public key: %w", s.Type, err)
	}
	if len(s.Body) != hpkeBodySize {
		return parsedStanza{}, fmt.Errorf("invalid %s stanza body size: got %d, want %d", s.Type, len(s.Body), hpkeBodySize)
	}
	return parsedStanza{
		keyFormat:  mlkem768P256Name,
		stanzaType: s.Type,
		tag:        tagBytes,
		enc:        enc,
		body:       s.Body,
	}, nil
}

type lughIdentity struct {
	spec identitySpec
}

func newLughIdentity(data []byte) (age.Identity, error) {
	spec, err := decodeIdentityPayload(data)
	if err != nil {
		return nil, err
	}
	return &lughIdentity{spec: spec}, nil
}

func (id *lughIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	var matching []parsedStanza
	for _, stanza := range stanzas {
		var parsed parsedStanza
		var err error
		switch stanza.Type {
		case mlkem768X25519Name:
			parsed, err = parseMLKEM768X25519Stanza(stanza)
		case mlkem768P256V2StanzaType, mlkem768P256StanzaType:
			parsed, err = parseMLKEM768P256TagStanza(stanza)
		default:
			continue
		}
		if err != nil {
			return nil, err
		}
		matching = append(matching, parsed)
	}
	if len(matching) == 0 {
		return nil, age.ErrIncorrectIdentity
	}

	socketPath, err := resolveSocketPath(id.spec.Socket)
	if err != nil {
		return nil, err
	}
	client, err := dialLugh(socketPath)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	var wantHash *[32]byte
	if id.spec.HasHash {
		wantHash = &id.spec.Hash
	}
	key, err := client.FindKey(wantHash)
	if errors.Is(err, errKeyMismatch) {
		return nil, age.ErrIncorrectIdentity
	}
	if err != nil {
		return nil, err
	}

	format := key.Key.Format
	var tagRec *tag.Recipient
	if format == mlkem768P256Name {
		var ok bool
		tagRec, ok = key.Recipient.(*tag.Recipient)
		if !ok {
			return nil, fmt.Errorf("unexpected recipient type %T for %s", key.Recipient, format)
		}
	}
	for _, stanza := range matching {
		if stanza.keyFormat != format {
			continue
		}
		info := mlkem768X25519HPKEInfo
		if tagRec != nil {
			var expTag []byte
			switch stanza.stanzaType {
			case mlkem768P256V2StanzaType:
				expTag, err = tagRec.TagV2(stanza.enc)
				info = mlkem768P256V2HPKEInfo
			case mlkem768P256StanzaType:
				expTag, err = tagRec.Tag(stanza.enc)
				info = mlkem768P256HPKEInfo
			}
			if err != nil {
				return nil, err
			}
			if subtle.ConstantTimeCompare(stanza.tag, expTag) != 1 {
				continue
			}
		}
		sharedSecret, err := client.Decapsulate(key.Key, stanza.enc)
		if err != nil {
			return nil, err
		}
		fileKey, openErr := openHPKE(key.Spec.kemID, info, sharedSecret, stanza.body)
		clear(sharedSecret)
		if openErr == nil {
			return fileKey, nil
		}
		if !errors.Is(openErr, errHPKEOpenFailed) {
			return nil, openErr
		}
	}
	return nil, age.ErrIncorrectIdentity
}

func newLughRecipientFromIdentity(data []byte) (age.Recipient, error) {
	spec, err := decodeIdentityPayload(data)
	if err != nil {
		return nil, err
	}
	socketPath, err := resolveSocketPath(spec.Socket)
	if err != nil {
		return nil, err
	}
	client, err := dialLugh(socketPath)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	var wantHash *[32]byte
	if spec.HasHash {
		wantHash = &spec.Hash
	}
	key, err := client.FindKey(wantHash)
	if err != nil {
		return nil, err
	}
	return key.Recipient, nil
}
