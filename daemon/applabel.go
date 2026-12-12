package main

// fix54r55: APK application label 解析（拦截名单显示应用名而非包名）。
// 纯子命令 app-label <apk路径>：解析二进制 AndroidManifest.xml 的
// application android:label（字面量或资源引用），引用时再解析
// resources.arsc（优先中文配置，其次默认配置）。不依赖 aapt/dumpsys
// （真机无 aapt，dumpsys 只给 labelRes id 不给本地化字符串）。
// 解析失败输出空行、退出码 1，调用方回退包名。

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"
)

const (
	resStringPoolType = 0x0001
	resTableType      = 0x0002
	resXMLType        = 0x0003
	resXMLStartElem   = 0x0102
	resTablePackage   = 0x0200
	resTableTypeChunk = 0x0201

	typedString    = 0x03
	typedReference = 0x01
	typedAttribute = 0x02

	noIndex = 0xffffffff
)

type chunkHeader struct {
	typ        uint16
	headerSize uint16
	size       uint32
	off        int
}

func readChunk(b []byte, off int) (chunkHeader, bool) {
	if off < 0 || off+8 > len(b) {
		return chunkHeader{}, false
	}
	c := chunkHeader{
		typ:        binary.LittleEndian.Uint16(b[off:]),
		headerSize: binary.LittleEndian.Uint16(b[off+2:]),
		size:       binary.LittleEndian.Uint32(b[off+4:]),
		off:        off,
	}
	if c.headerSize < 8 || c.size < uint32(c.headerSize) || off+int(c.size) > len(b) {
		return chunkHeader{}, false
	}
	return c, true
}

func u16at(b []byte, off int) (uint16, bool) {
	if off < 0 || off+2 > len(b) {
		return 0, false
	}
	return binary.LittleEndian.Uint16(b[off:]), true
}

func u32at(b []byte, off int) (uint32, bool) {
	if off < 0 || off+4 > len(b) {
		return 0, false
	}
	return binary.LittleEndian.Uint32(b[off:]), true
}

// stringPool 解析 ResStringPool，返回全部字符串（解析不了的位置为空串）。
func stringPool(b []byte, c chunkHeader) []string {
	if c.typ != resStringPoolType || c.headerSize < 28 {
		return nil
	}
	count, ok1 := u32at(b, c.off+8)
	flags, ok2 := u32at(b, c.off+16)
	stringsStart, ok3 := u32at(b, c.off+20)
	if !ok1 || !ok2 || !ok3 || count > 1<<20 {
		return nil
	}
	utf8 := flags&0x100 != 0
	out := make([]string, count)
	base := c.off + int(stringsStart)
	for i := uint32(0); i < count; i++ {
		rel, ok := u32at(b, c.off+int(c.headerSize)+int(i)*4)
		if !ok {
			continue
		}
		out[i] = poolString(b, base+int(rel), utf8, c.off+int(c.size))
	}
	return out
}

func poolString(b []byte, off int, utf8 bool, limit int) string {
	if off < 0 || off >= limit || off >= len(b) {
		return ""
	}
	if utf8 {
		// 两个长度：字符数、字节数，各 1 或 2 字节（高位续）。
		p := off
		for n := 0; n < 2; n++ {
			if p >= len(b) {
				return ""
			}
			v := b[p]
			p++
			if v&0x80 != 0 {
				if p >= len(b) {
					return ""
				}
				if n == 1 {
					// 字节数
					l := int(v&0x7f)<<8 | int(b[p])
					p++
					if p+l > len(b) || p+l > limit {
						return ""
					}
					return string(b[p : p+l])
				}
				p++
			} else if n == 1 {
				l := int(v)
				if p+l > len(b) || p+l > limit {
					return ""
				}
				return string(b[p : p+l])
			}
		}
		return ""
	}
	// UTF-16：长度 u16，高位续第二个 u16。
	l, ok := u16at(b, off)
	if !ok {
		return ""
	}
	p := off + 2
	n := int(l)
	if l&0x8000 != 0 {
		l2, ok := u16at(b, p)
		if !ok {
			return ""
		}
		n = int(l&0x7fff)<<16 | int(l2)
		p += 2
	}
	if n < 0 || n > 1<<16 || p+n*2 > len(b) || p+n*2 > limit {
		return ""
	}
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = binary.LittleEndian.Uint16(b[p+i*2:])
	}
	return string(utf16.Decode(u))
}

// manifestLabel 返回字面量 label 或资源 id（二选一）。
func manifestLabel(axml []byte) (string, uint32) {
	top, ok := readChunk(axml, 0)
	if !ok || top.typ != resXMLType {
		return "", 0
	}
	var pool []string
	for off := int(top.headerSize); off+8 <= int(top.size); {
		c, ok := readChunk(axml, off)
		if !ok {
			break
		}
		switch c.typ {
		case resStringPoolType:
			if pool == nil {
				pool = stringPool(axml, c)
			}
		case resXMLStartElem:
			if s, id, found := startElemLabel(axml, c, pool); found {
				return s, id
			}
		}
		off += int(c.size)
	}
	return "", 0
}

func startElemLabel(b []byte, c chunkHeader, pool []string) (string, uint32, bool) {
	// node 头 16 字节后是 attrExt 20 字节。
	if c.headerSize < 16 || int(c.size) < 36 {
		return "", 0, false
	}
	nameIdx, ok := u32at(b, c.off+20)
	if !ok || int(nameIdx) >= len(pool) || pool[nameIdx] != "application" {
		return "", 0, false
	}
	attrStart, ok1 := u16at(b, c.off+24)
	attrSize, ok2 := u16at(b, c.off+26)
	attrCount, ok3 := u16at(b, c.off+28)
	if !ok1 || !ok2 || !ok3 || attrSize < 20 {
		return "", 0, false
	}
	base := c.off + 16 + int(attrStart)
	for i := 0; i < int(attrCount); i++ {
		a := base + i*int(attrSize)
		if a+20 > c.off+int(c.size) || a+20 > len(b) {
			break
		}
		anIdx, _ := u32at(b, a+4)
		if int(anIdx) >= len(pool) || pool[anIdx] != "label" {
			continue
		}
		raw, _ := u32at(b, a+8)
		if raw != noIndex && int(raw) < len(pool) && pool[raw] != "" {
			return pool[raw], 0, true
		}
		dataType := b[a+15]
		data, _ := u32at(b, a+16)
		switch dataType {
		case typedString:
			if int(data) < len(pool) {
				return pool[data], 0, true
			}
		case typedReference, typedAttribute:
			return "", data, true
		}
		return "", 0, true
	}
	return "", 0, false
}

// arscLabel 在 resources.arsc 里按资源 id 查字符串，中文配置优先。
func arscLabel(arsc []byte, resID uint32, depth int) string {
	if depth > 4 || resID == 0 {
		return ""
	}
	top, ok := readChunk(arsc, 0)
	if !ok || top.typ != resTableType {
		return ""
	}
	var global []string
	type cand struct {
		score int
		val   string
		ref   uint32
	}
	var best *cand
	wantPkg := resID >> 24
	wantType := (resID >> 16) & 0xff
	wantEntry := resID & 0xffff
	for off := int(top.headerSize); off+8 <= int(top.size); {
		c, ok := readChunk(arsc, off)
		if !ok {
			break
		}
		switch c.typ {
		case resStringPoolType:
			if global == nil {
				global = stringPool(arsc, c)
			}
		case resTablePackage:
			pkgID, _ := u32at(arsc, c.off+8)
			if pkgID != wantPkg && wantPkg != 0x7f {
				break
			}
			// 包内子块：type/key 字符串池、typeSpec、type。
			for so := c.off + int(c.headerSize); so+8 <= c.off+int(c.size); {
				sc, ok := readChunk(arsc, so)
				if !ok {
					break
				}
				if sc.typ == resTableTypeChunk {
					if v, ref, score, found := typeEntry(arsc, sc, wantType, wantEntry, global); found {
						if best == nil || score > best.score {
							best = &cand{score: score, val: v, ref: ref}
						}
					}
				}
				so += int(sc.size)
			}
		}
		off += int(c.size)
	}
	if best == nil {
		return ""
	}
	if best.val != "" {
		return best.val
	}
	if best.ref != 0 && best.ref != resID {
		return arscLabel(arsc, best.ref, depth+1)
	}
	return ""
}

func typeEntry(b []byte, c chunkHeader, wantType, wantEntry uint32, global []string) (string, uint32, int, bool) {
	if int(c.size) < 20 || c.off+20 > len(b) {
		return "", 0, 0, false
	}
	id := uint32(b[c.off+8])
	flags := b[c.off+9]
	if id != wantType {
		return "", 0, 0, false
	}
	entryCount, ok1 := u32at(b, c.off+12)
	entriesStart, ok2 := u32at(b, c.off+16)
	if !ok1 || !ok2 {
		return "", 0, 0, false
	}
	// 配置语言：config 在 +20，language 在 config+8（2 字节）。
	score := 10
	if c.off+32 <= len(b) {
		lang := string(b[c.off+28 : c.off+30])
		country := string(b[c.off+30 : c.off+32])
		switch {
		case lang == "zh" && (country == "CN" || country == "SG"):
			score = 100
		case lang == "zh":
			score = 90
		case lang == "\x00\x00":
			score = 50
		case lang == "en":
			score = 40
		default:
			score = 10
		}
	}
	offsetsBase := c.off + int(c.headerSize)
	var entryOff uint32
	found := false
	switch {
	case flags&0x01 != 0: // FLAG_SPARSE：(idx,offset/4) u16 对
		for i := uint32(0); i < entryCount; i++ {
			idx, ok1 := u16at(b, offsetsBase+int(i)*4)
			off4, ok2 := u16at(b, offsetsBase+int(i)*4+2)
			if !ok1 || !ok2 {
				break
			}
			if uint32(idx) == wantEntry {
				entryOff = uint32(off4) * 4
				found = true
				break
			}
		}
	case flags&0x02 != 0: // FLAG_OFFSET16
		if wantEntry < entryCount {
			v, ok := u16at(b, offsetsBase+int(wantEntry)*2)
			if ok && v != 0xffff {
				entryOff = uint32(v) * 4
				found = true
			}
		}
	default:
		if wantEntry < entryCount {
			v, ok := u32at(b, offsetsBase+int(wantEntry)*4)
			if ok && v != noIndex {
				entryOff = v
				found = true
			}
		}
	}
	if !found {
		return "", 0, 0, false
	}
	e := c.off + int(entriesStart) + int(entryOff)
	eSize, ok1 := u16at(b, e)
	eFlags, ok2 := u16at(b, e+2)
	if !ok1 || !ok2 || eFlags&0x0001 != 0 { // complex 条目不处理
		return "", 0, 0, false
	}
	v := e + int(eSize)
	if v+8 > len(b) || v+8 > c.off+int(c.size) {
		return "", 0, 0, false
	}
	dataType := b[v+3]
	data, _ := u32at(b, v+4)
	switch dataType {
	case typedString:
		if int(data) < len(global) && global[data] != "" {
			return global[data], 0, score, true
		}
	case typedReference, typedAttribute:
		return "", data, score, true
	}
	return "", 0, 0, false
}

func apkLabel(path string) string {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return ""
	}
	defer zr.Close()
	var manifest, arsc []byte
	for _, f := range zr.File {
		if f.Name != "AndroidManifest.xml" && f.Name != "resources.arsc" {
			continue
		}
		if f.UncompressedSize64 > 64<<20 {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rc, 64<<20))
		rc.Close()
		if err != nil {
			continue
		}
		if f.Name == "AndroidManifest.xml" {
			manifest = data
		} else {
			arsc = data
		}
	}
	if manifest == nil {
		return ""
	}
	// 已是明文 XML 的极少数情况（测试包）：直接找 label="..."。
	if bytes.HasPrefix(bytes.TrimSpace(manifest), []byte("<")) {
		return plainXMLLabel(string(manifest))
	}
	label, resID := manifestLabel(manifest)
	if label != "" {
		return cleanLabel(label)
	}
	if resID != 0 && arsc != nil {
		return cleanLabel(arscLabel(arsc, resID, 0))
	}
	return ""
}

func plainXMLLabel(s string) string {
	i := strings.Index(s, "<application")
	if i < 0 {
		return ""
	}
	seg := s[i:]
	if j := strings.Index(seg, ">"); j >= 0 {
		seg = seg[:j]
	}
	for _, key := range []string{`android:label="`, `label="`} {
		if k := strings.Index(seg, key); k >= 0 {
			rest := seg[k+len(key):]
			if e := strings.Index(rest, `"`); e > 0 {
				return cleanLabel(rest[:e])
			}
		}
	}
	return ""
}

func cleanLabel(s string) string {
	s = strings.TrimSpace(s)
	// 标签里不许带分隔符/换行，防面板与缓存格式被撑坏。
	s = strings.NewReplacer("\t", " ", "\n", " ", "\r", " ", "|", " ").Replace(s)
	if strings.HasPrefix(s, "@") { // 未解析的资源引用不算名字
		return ""
	}
	if len([]rune(s)) > 40 {
		s = string([]rune(s)[:40])
	}
	return s
}

// appLabelCmd: app-label <apk路径>，输出一行应用名（失败空行+rc1）。
func appLabelCmd(args []string) int {
	if len(args) < 1 {
		fmt.Println()
		return 1
	}
	label := apkLabel(args[0])
	fmt.Println(label)
	if label == "" {
		return 1
	}
	return 0
}
