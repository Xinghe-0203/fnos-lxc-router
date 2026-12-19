package openclashmeta

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
)

// GuestAPKCheck describes compatibility with the keys in ONE pinned guest
// image. It is not authentication of the image, publisher or package payload.
type GuestAPKCheck struct {
	KeyCount int    `json:"keyCount"`
	SignerID string `json:"signerKeyID"`
	Status   string `json:"status"`
}

const (
	sigUnknown  = "no-matching-guest-key"
	sigInvalid  = "invalid-metadata-signature"
	sigValid    = "metadata-signature-only"
	guestKeyDir = "etc/apk/keys/"
)

var errGuestKeys = errors.New("来宾 APK 公钥清单不完整或格式不符，停止核验")

func guestPEM(name string) bool {
	switch name {
	case guestKeyDir + "istore.pem", guestKeyDir + "openwrt-25.12.pem", guestKeyDir + "public-key.pem":
		return true
	}
	return false
}

type apkID [16]byte
type apkGuestKeys map[apkID]*ecdsa.PublicKey

// No external key source or override. The pinned 25.12.6 guest has exactly
// three P-256 PEM files. Reject other encodings and ambiguous key identities.
func parseGuestKeys(files map[string][]byte) (apkGuestKeys, error) {
	if len(files) != 3 {
		return nil, errGuestKeys
	}
	keys := make(apkGuestKeys)
	for name, raw := range files {
		if !guestPEM(name) || !bytes.HasPrefix(raw, []byte("-----BEGIN PUBLIC KEY-----\n")) ||
			bytes.Count(raw, []byte("-----BEGIN")) != 1 {
			return nil, errGuestKeys
		}
		b, tail := pem.Decode(raw)
		if b == nil || b.Type != "PUBLIC KEY" || len(b.Headers) != 0 || len(tail) != 0 {
			return nil, errGuestKeys
		}
		pk, err := x509.ParsePKIXPublicKey(b.Bytes)
		key, ok := pk.(*ecdsa.PublicKey)
		if err != nil || !ok || key.Curve != elliptic.P256() {
			return nil, errGuestKeys
		}
		// apk-tools 3.0.5 crypto_mbedtls.c fingerprints the encoded public
		// point, not the PEM, SubjectPublicKeyInfo or a GPG fingerprint.
		ecdh, err := key.ECDH()
		if err != nil {
			return nil, errGuestKeys
		}
		digest := sha512.Sum512(ecdh.Bytes())
		id := apkID(digest[:16])
		if keys[id] != nil {
			return nil, errGuestKeys
		}
		keys[id] = key
	}
	return keys, nil
}

type apkSignature struct {
	id        apkID
	hash      [sha512.Size]byte
	signature []byte
}

// Narrow decoder for the pinned v3 ADB block ordering. Caller already checked
// the compressed file digest and decoded the ADB metadata block. Accept a
// single v0/SHA-512 signature only. Other formats require a separate review.
func readAPKSignature(r io.Reader, schema string, metadata []byte) (apkSignature, error) {
	var sig apkSignature
	if schema != "pckg" && schema != "indx" {
		return sig, errPlugin
	}
	pad := func(n int) bool {
		var b [7]byte
		k := (-n) & 7
		if _, err := io.ReadFull(r, b[:k]); err != nil {
			return false
		}
		return b == [7]byte{}
	}
	var u [4]byte
	if !pad(4 + len(metadata)) {
		return sig, errPlugin
	}
	if _, err := io.ReadFull(r, u[:]); err != nil {
		return sig, errPlugin
	}
	block := binary.LittleEndian.Uint32(u[:])
	n := int(block & 0x3fffffff)
	// 4-byte block header, 18-byte signature header and DER P-256 signature.
	if block>>30 != 1 || n < 4+18+8 || n > 4+18+72 {
		return sig, errPlugin
	}
	payload := make([]byte, n-4)
	if _, err := io.ReadFull(r, payload); err != nil || payload[0] != 0 || payload[1] != 4 || !pad(n) {
		return sig, errPlugin
	}
	if schema == "pckg" {
		// Read the next block header only. Never execute or extract its data.
		if _, err := io.ReadFull(r, u[:]); err != nil {
			return sig, errPlugin
		}
		v := binary.LittleEndian.Uint32(u[:])
		if v>>30 != 2 || v&0x3fffffff <= 4 {
			return sig, errPlugin
		}
	} else if _, err := io.ReadFull(r, u[:1]); err != io.EOF {
		return sig, errPlugin
	}
	copy(sig.id[:], payload[2:18])
	if sig.id == (apkID{}) {
		return apkSignature{}, errPlugin
	}
	// adb.c: digest of little-endian schema bytes, sign_v0 header (including
	// signer id) and SHA-512 of the metadata, then ECDSA with SHA-512.
	md := sha512.Sum512(metadata)
	buf := append([]byte(schema), payload[:18]...)
	sig.hash = sha512.Sum512(append(buf, md[:]...))
	sig.signature = payload[18:]
	return sig, nil
}

func (s apkSignature) inspect(keys apkGuestKeys) GuestAPKCheck {
	result := GuestAPKCheck{len(keys), hex.EncodeToString(s.id[:]), sigUnknown}
	if key := keys[s.id]; key != nil {
		result.Status = sigInvalid
		if ecdsa.VerifyASN1(key, s.hash[:], s.signature) {
			result.Status = sigValid
		}
	}
	return result
}

// An inventory entry, a matching key ID or an absent result is not a
// successful APK metadata check. IPK has no ADB signature check here.
func (r Report) HasGaps() bool {
	return len(r.MissingDeclared)+len(r.MissingFirewall4) > 0 ||
		(r.Manager == "apk" && (r.GuestAPK == nil || r.GuestAPK.Status != sigValid))
}
