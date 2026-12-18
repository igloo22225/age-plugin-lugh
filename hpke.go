package main

import (
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	mlkem768X25519Name     = "mlkem768x25519"
	mlkem768X25519KEMID    = uint16(0x647a)
	mlkem768X25519PubSize  = mlkem.EncapsulationKeySize768 + 32
	mlkem768X25519EncSize  = mlkem.CiphertextSize768 + 32
	mlkem768X25519HPKEInfo = "age-encryption.org/mlkem768x25519"

	mlkem768P256Name         = "mlkem768p256"
	mlkem768P256StanzaType   = "mlkem768p256tag"
	mlkem768P256V2StanzaType = "mlkem768p256tagv2"
	mlkem768P256KEMID        = uint16(0x0050)
	mlkem768P256PubSize      = mlkem.EncapsulationKeySize768 + 65
	mlkem768P256EncSize      = mlkem.CiphertextSize768 + 65
	mlkem768P256TagSize      = 4
	mlkem768P256HPKEInfo     = "age-encryption.org/mlkem768p256tag"
	mlkem768P256V2HPKEInfo   = "age-encryption.org/mlkem768p256tagv2"

	hpkeBodySize   = 16 + chacha20poly1305.Overhead
	hpkeSecretSize = 32
)

var errHPKEOpenFailed = errors.New("failed to decrypt file key")

func openHPKE(kemID uint16, info string, sharedSecret, body []byte) ([]byte, error) {
	if len(sharedSecret) != hpkeSecretSize {
		return nil, fmt.Errorf("invalid shared secret length %d", len(sharedSecret))
	}
	if len(body) != hpkeBodySize {
		return nil, fmt.Errorf("invalid encrypted file key length %d", len(body))
	}

	suiteID := []byte{'H', 'P', 'K', 'E', byte(kemID >> 8), byte(kemID), 0x00, 0x01, 0x00, 0x03}
	labeledExtract := func(salt []byte, label string, ikm []byte) ([]byte, error) {
		labeledIKM := make([]byte, 0, len("HPKE-v1")+len(suiteID)+len(label)+len(ikm))
		labeledIKM = append(labeledIKM, "HPKE-v1"...)
		labeledIKM = append(labeledIKM, suiteID...)
		labeledIKM = append(labeledIKM, label...)
		labeledIKM = append(labeledIKM, ikm...)
		defer clear(labeledIKM)
		return hkdf.Extract(sha256.New, labeledIKM, salt)
	}
	labeledExpand := func(prk []byte, label string, info []byte, length int) ([]byte, error) {
		labeledInfo := make([]byte, 0, 2+len("HPKE-v1")+len(suiteID)+len(label)+len(info))
		labeledInfo = binary.BigEndian.AppendUint16(labeledInfo, uint16(length))
		labeledInfo = append(labeledInfo, "HPKE-v1"...)
		labeledInfo = append(labeledInfo, suiteID...)
		labeledInfo = append(labeledInfo, label...)
		labeledInfo = append(labeledInfo, info...)
		defer clear(labeledInfo)
		return hkdf.Expand(sha256.New, prk, string(labeledInfo), length)
	}

	pskIDHash, err := labeledExtract(nil, "psk_id_hash", nil)
	if err != nil {
		return nil, fmt.Errorf("HPKE psk_id_hash: %w", err)
	}
	defer clear(pskIDHash)
	infoHash, err := labeledExtract(nil, "info_hash", []byte(info))
	if err != nil {
		return nil, fmt.Errorf("HPKE info_hash: %w", err)
	}
	defer clear(infoHash)
	ksContext := make([]byte, 1, 1+len(pskIDHash)+len(infoHash))
	ksContext = append(ksContext, pskIDHash...)
	ksContext = append(ksContext, infoHash...)
	defer clear(ksContext)

	secret, err := labeledExtract(sharedSecret, "secret", nil)
	if err != nil {
		return nil, fmt.Errorf("HPKE secret: %w", err)
	}
	defer clear(secret)
	key, err := labeledExpand(secret, "key", ksContext, chacha20poly1305.KeySize)
	if err != nil {
		return nil, fmt.Errorf("HPKE key: %w", err)
	}
	defer clear(key)
	nonce, err := labeledExpand(secret, "base_nonce", ksContext, chacha20poly1305.NonceSize)
	if err != nil {
		return nil, fmt.Errorf("HPKE nonce: %w", err)
	}
	defer clear(nonce)

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, fmt.Errorf("HPKE AEAD: %w", err)
	}
	fileKey, err := aead.Open(nil, nonce, body, nil)
	if err != nil {
		return nil, errHPKEOpenFailed
	}
	if len(fileKey) != 16 {
		clear(fileKey)
		return nil, errors.New("invalid decrypted file key length")
	}
	return fileKey, nil
}
