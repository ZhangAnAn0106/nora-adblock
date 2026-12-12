package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"testing"
)

// buildQUICClientHello 造一个最小 ClientHello，带 server_name 扩展。
func buildQUICClientHello(sni string) []byte {
	var body []byte
	body = append(body, 0x03, 0x03)             // legacy_version
	body = append(body, make([]byte, 32)...)    // random
	body = append(body, 0x00)                   // session_id len
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher_suites（2 字节长度）
	body = append(body, 0x01, 0x00)             // compression
	var ext []byte
	// fix54r3: real server_name layout list_len(2)+name_type(1)+
	// name_len(2)+name; the old fixture omitted list_len.
	entry := append([]byte{0x00, byte(len(sni) >> 8), byte(len(sni))}, []byte(sni)...)
	sn := append([]byte{byte(len(entry) >> 8), byte(len(entry))}, entry...)
	snExt := append([]byte{0x00, 0x00, byte(len(sn) >> 8), byte(len(sn))}, sn...)
	ext = append(ext, snExt...)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	out := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(out, body...)
}

func buildInitial(t *testing.T, dcid []byte, ch []byte) []byte {
	t.Helper()
	return buildInitialWithPNLen(t, dcid, ch, 4)
}

// buildInitialWithPNLen builds a real-wire Initial with pn=0 encoded in
// pnLen bytes. fix54r3: pnLen-1 lives in the low 2 bits of the first
// byte (header-protected with mask[0]); the pn bytes themselves are the
// packet number (0), header-protected with mask[1:]. The old fixture
// put pnLen-1 in pn[0] (0x03,0,0,1), matching the parser's bug.
func buildInitialWithPNLen(t *testing.T, dcid []byte, ch []byte, pnLen int) []byte {
	t.Helper()
	if pnLen < 1 || pnLen > 4 {
		t.Fatalf("pnLen %d out of range", pnLen)
	}
	initial := hkdfExtract(quicV1Salt, dcid)
	clientSecret := hkdfExpandLabel(initial, "client in", 32) // fix54r33 RFC9001
	key := hkdfExpandLabel(clientSecret, "quic key", 16)
	iv := hkdfExpandLabel(clientSecret, "quic iv", 12)
	hp := hkdfExpandLabel(clientSecret, "quic hp", 16)
	// CRYPTO 帧：type 0x06, offset 0, len
	var frames []byte
	frames = append(frames, 0x06, 0x00)
	frames = append(frames, byte(0x40|(len(ch)>>8)), byte(len(ch))) // 2 字节 varint
	frames = append(frames, ch...)
	for len(frames) < 1163 { // 保证 sample 够 16 字节
		frames = append(frames, 0x00)
	}
	// 头：long header, v1, DCID, SCID 空, token 空, length, pn
	var hdr []byte
	hdr = append(hdr, 0xc0|byte(pnLen-1), 0x00, 0x00, 0x00, 0x01, byte(len(dcid))) // fix54r3
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0x00) // scid len
	hdr = append(hdr, 0x00) // token len
	length := pnLen + len(frames) + 16
	hdr = append(hdr, byte(0x40|(length>>8)), byte(length)) // 2 字节 varint（0b01 前缀）
	pnOffset := len(hdr)
	pn := make([]byte, pnLen) // fix54r3: pn=0
	hdr = append(hdr, pn...)
	// nonce
	nonce := make([]byte, 12)
	copy(nonce, iv)
	for i := 0; i < pnLen; i++ {
		nonce[len(nonce)-pnLen+i] ^= pn[i]
	}
	blk, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(blk)
	sealed := aead.Seal(nil, nonce, frames, hdr)
	pkt := append(append([]byte{}, hdr...), sealed...)
	// 头保护
	hb, _ := aes.NewCipher(hp)
	sample := pkt[pnOffset+4 : pnOffset+4+16]
	mask := make([]byte, 16)
	hb.Encrypt(mask, sample)
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		pkt[pnOffset+i] ^= mask[1+i]
	}
	return pkt
}

func TestParseInitialSNI(t *testing.T) {
	dcid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	pkt := buildInitial(t, dcid, buildQUICClientHello("ads.example.com"))
	got, err := ParseInitialSNI(pkt)
	if err != nil {
		t.Fatalf("ParseInitialSNI: %v", err)
	}
	if got != "ads.example.com" {
		t.Fatalf("SNI = %q, want ads.example.com", got)
	}
}

func TestParseInitialSNI_UpperCaseNormalized(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	pkt := buildInitial(t, dcid, buildQUICClientHello("ADS.Example.COM"))
	got, err := ParseInitialSNI(pkt)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if got != "ads.example.com" {
		t.Fatalf("SNI = %q, want lowercased", got)
	}
}

func TestParseInitialSNI_Rejects(t *testing.T) {
	// 短包
	if _, err := ParseInitialSNI([]byte{}); err == nil {
		t.Fatal("empty packet should fail")
	}
	// 短头（高位为 1 但不够长）
	if _, err := ParseInitialSNI([]byte{0xc0}); err == nil {
		t.Fatal("short long-header should fail")
	}
	// 不是长包头
	if _, err := ParseInitialSNI([]byte{0x00, 0, 0, 0, 1}); err == nil {
		t.Fatal("non-long header should fail")
	}
	// 版本不支持
	pkt := buildInitial(t, []byte{1, 2, 3, 4, 5, 6, 7, 8}, buildQUICClientHello("a.com"))
	pkt[4] = 0x02
	if _, err := ParseInitialSNI(pkt); err == nil {
		t.Fatal("v2 should be rejected, not guessed")
	}
	// 头保护/解密失败：动一个密文字节
	pkt2 := buildInitial(t, []byte{1, 2, 3, 4, 5, 6, 7, 8}, buildQUICClientHello("a.com"))
	pkt2[len(pkt2)-1] ^= 0xff
	if _, err := ParseInitialSNI(pkt2); err == nil {
		t.Fatal("tampered ciphertext should fail")
	}
}

func TestVarint(t *testing.T) {
	cases := []struct {
		in   []byte
		want uint64
		n    int
	}{
		{[]byte{0x00}, 0, 1},
		{[]byte{0x3f}, 63, 1},
		{[]byte{0x40, 0x40}, 64, 2},
		{[]byte{0x80, 0x00, 0x01, 0x00}, 256, 4},
	}
	for _, c := range cases {
		got, n, err := readVarint(c.in)
		if err != nil || got != c.want || n != c.n {
			t.Fatalf("readVarint(%v) = %d,%d,%v want %d,%d", c.in, got, n, err, c.want, c.n)
		}
	}
	_ = binary.BigEndian
}
