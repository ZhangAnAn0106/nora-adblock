package main

// QUIC（UDP/443）Initial 解析（1.4.0）。
//
// 目的：QUIC 模式 2 需要按域名判断，而 QUIC 的 SNI 只在 Initial 包的
// CRYPTO 帧里、且被加密。RFC 9001 §5.2 规定客户端 Initial 的密钥由
// 明文 DCID 与固定 salt 派生，所以服务端（和本模块）可以在不解密会话的
// 前提下看到 ClientHello 里的 SNI。
//
// 本文件只做纯函数解析：给一段 UDP 载荷，返回 SNI 与是否解析成功。
// 不碰 nfqueue / iptables，便于单元测试。

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
)

// RFC 9001 §5.2 的 v1 salt。
var quicV1Salt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

var (
	ErrNotQUIC     = errors.New("quic: not a long-header initial packet")
	ErrShort       = errors.New("quic: packet too short")
	ErrNoSNI       = errors.New("quic: no server_name in client hello")
	ErrBadVersion  = errors.New("quic: unsupported version")
	ErrDecryptFail = errors.New("quic: header protection / decrypt failed")
)

// hkdfExtract 实现 HKDF-Extract（RFC 5869）。Go 1.23 标准库没有
// crypto/hkdf，且本模块离线构建，不引入 x/crypto。
func hkdfExtract(salt, ikm []byte) []byte {
	h := hmac.New(sha256.New, salt)
	h.Write(ikm)
	return h.Sum(nil)
}

// hkdfExpand 实现 HKDF-Expand（单块足够，输出 ≤ 32 字节）。
func hkdfExpand(prk, info []byte, n int) []byte {
	var out, t []byte
	for i := byte(1); len(out) < n; i++ {
		h := hmac.New(sha256.New, prk)
		h.Write(t)
		h.Write(info)
		h.Write([]byte{i})
		t = h.Sum(nil)
		out = append(out, t...)
	}
	return out[:n]
}

// hkdfExpandLabel 是 TLS 1.3 的 HKDF-Expand-Label（RFC 8446 §7.1）。
func hkdfExpandLabel(secret []byte, label string, length int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 2+1+len(full)+1)
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], uint16(length))
	info = append(info, n[:]...)
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0) // 空 context
	return hkdfExpand(secret, info, length)
}

// readVarint 读 QUIC 变长整数（RFC 9000 §16）。
func readVarint(b []byte) (uint64, int, error) {
	if len(b) < 1 {
		return 0, 0, ErrShort
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, ErrShort
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n, nil
}

// ParseInitialSNI 从一段 UDP 载荷里取出 QUIC Initial 的 SNI。
func ParseInitialSNI(pkt []byte) (string, error) {
	if len(pkt) < 1 {
		return "", ErrShort
	}
	// 长包头：0x80 置位；0x40 是 fixed bit，也必须是 1。
	// 包类型在 bit 4-5，(pkt[0]>>4)&0x03 == 0 才是 Initial。
	if pkt[0]&0xc0 != 0xc0 || (pkt[0]>>4)&0x03 != 0 {
		return "", ErrNotQUIC
	}
	if len(pkt) < 7 {
		return "", ErrShort
	}
	ver := binary.BigEndian.Uint32(pkt[1:5])
	if ver != 1 {
		return "", ErrBadVersion // 只支持 v1；v2/draft 不猜
	}
	dcidLen := int(pkt[5])
	if dcidLen == 0 || dcidLen > 20 || len(pkt) < 6+dcidLen+1 {
		return "", ErrShort
	}
	dcid := pkt[6 : 6+dcidLen]
	p := 6 + dcidLen
	scidLen := int(pkt[p])
	p++
	if scidLen > 20 || len(pkt) < p+scidLen+1 {
		return "", ErrShort
	}
	p += scidLen
	tokenLen, n, err := readVarint(pkt[p:])
	if err != nil {
		return "", err
	}
	p += n
	if uint64(len(pkt)) < uint64(p)+tokenLen {
		return "", ErrShort
	}
	p += int(tokenLen)
	length, n, err := readVarint(pkt[p:])
	if err != nil {
		return "", err
	}
	p += n
	if p >= len(pkt) {
		return "", ErrShort
	}
	pnOffset := p
	if uint64(len(pkt)) < uint64(pnOffset)+4+16 {
		return "", ErrShort
	}

	// 派生客户端 Initial 密钥（RFC 9001 §5.2）。
	initial := hkdfExtract(quicV1Salt, dcid)
	key := hkdfExpandLabel(initial, "quic key", 16)
	iv := hkdfExpandLabel(initial, "quic iv", 12)
	hp := hkdfExpandLabel(initial, "quic hp", 16)

	// 去头保护：mask 用 hp 对 pn_offset+4 起的 16 字节做 AES-ECB。
	block, err := aes.NewCipher(hp)
	if err != nil {
		return "", err
	}
	sample := pkt[pnOffset+4 : pnOffset+4+16]
	mask := make([]byte, 16)
	block.Encrypt(mask, sample)
	// pn 长度藏在受保护首字节的低 2 位，必须先解保护再读（RFC 9000 §17.2）。
	pnLen := int((pkt[pnOffset]^mask[1])&0x03) + 1
	hdr := make([]byte, pnOffset+pnLen)
	copy(hdr, pkt[:pnOffset+pnLen])
	hdr[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		hdr[pnOffset+i] ^= mask[1+i]
	}
	aead, err := cipher.NewGCM(mustAES(key))
	if err != nil {
		return "", err
	}
	nonce := make([]byte, 12)
	copy(nonce, iv)
	for i := 0; i < pnLen; i++ {
		nonce[len(nonce)-pnLen+i] ^= hdr[pnOffset+i]
	}
	end := pnOffset + int(length)
	if end > len(pkt) || end < pnOffset+pnLen {
		return "", ErrShort
	}
	plain, err := aead.Open(nil, nonce, pkt[pnOffset+pnLen:end], hdr)
	if err != nil {
		return "", ErrDecryptFail
	}

	// 从帧里拼出 CRYPTO 流（只认 offset=0 起的第一段）。
	var cryptoStream []byte
	for i := 0; i < len(plain); {
		ft := plain[i]
		i++
		switch ft {
		case 0x00, 0x01: // PADDING / PING：无字段
		case 0x02, 0x03: // ACK：跳过
			return "", ErrNoSNI
		case 0x06: // CRYPTO
			off, n1, e := readVarint(plain[i:])
			if e != nil {
				return "", e
			}
			i += n1
			ln, n2, e := readVarint(plain[i:])
			if e != nil {
				return "", e
			}
			i += n2
			if uint64(len(plain)) < uint64(i)+ln {
				return "", ErrShort
			}
			if off == 0 {
				cryptoStream = plain[i : i+int(ln)]
			}
			i += int(ln)
		default:
			// 其他帧不解析：Initial 里的 CRYPTO 一定在最前面。
			return sniFromClientHello(cryptoStream)
		}
		if len(cryptoStream) > 0 {
			break
		}
	}
	return sniFromClientHello(cryptoStream)
}

func mustAES(key []byte) cipher.Block {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	return b
}

// sniFromClientHello 从 TLS ClientHello 里取 server_name（extension 0）。
func sniFromClientHello(b []byte) (string, error) {
	if len(b) < 4 || b[0] != 0x01 { // handshake type = client_hello
		return "", ErrNoSNI
	}
	// 跳过 handshake 头（1 类型 + 3 长度）
	p := 4
	skip := func(n int) bool { p += n; return p <= len(b) }
	if !skip(2 + 32) { // legacy_version + random
		return "", ErrNoSNI
	}
	if p >= len(b) {
		return "", ErrNoSNI
	}
	sidLen := int(b[p])
	if !skip(1 + sidLen) {
		return "", ErrNoSNI
	}
	if p+2 > len(b) {
		return "", ErrNoSNI
	}
	csLen := int(binary.BigEndian.Uint16(b[p:]))
	if !skip(2 + csLen) {
		return "", ErrNoSNI
	}
	if p >= len(b) {
		return "", ErrNoSNI
	}
	compLen := int(b[p])
	if !skip(1 + compLen) {
		return "", ErrNoSNI
	}
	if p+2 > len(b) {
		return "", ErrNoSNI
	}
	extTotal := int(binary.BigEndian.Uint16(b[p:]))
	p += 2
	endExt := p + extTotal
	if endExt > len(b) {
		return "", ErrNoSNI
	}
	for p+4 <= endExt {
		et := binary.BigEndian.Uint16(b[p:])
		el := int(binary.BigEndian.Uint16(b[p+2:]))
		p += 4
		if p+el > endExt {
			return "", ErrNoSNI
		}
		if et == 0 { // server_name
			d := b[p : p+el]
			if len(d) < 3 {
				return "", ErrNoSNI
			}
			nl := int(binary.BigEndian.Uint16(d[1:]))
			if 3+nl > len(d) {
				return "", ErrNoSNI
			}
			return strings.ToLower(string(d[3 : 3+nl])), nil
		}
		p += el
	}
	return "", ErrNoSNI
}
