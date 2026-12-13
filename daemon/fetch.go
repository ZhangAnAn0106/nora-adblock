package main

// fetch 子命令（1.5.1）：内置 HTTPS 下载器，云端规则下载不再依赖
// 系统 curl/wget——KernelSU service 上下文 PATH 里没有 curl 时
// （真机 2026-12-13 实测：16 次全报「没有 curl/wget」，名单刷空
// 后下不回来），adblock.sh fetch_url 回落到本子命令。
// 用法: fetch <url> <out> <max-seconds> <proxy-url-or--> [header]
// 输出一行 "<http_code> <remote_ip>"，与 curl -w 格式一致；
// 退出码 0=拿到 HTTP 响应（状态码由调用方判），1=传输失败。
// 只许 https，重定向不许降级，上限 8MB。

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

func fetchCmd(args []string) int {
	if len(args) < 4 {
		fmt.Println("000 ")
		return 1
	}
	rawURL, out := args[0], args[1]
	maxSec, err := strconv.Atoi(args[2])
	if err != nil || maxSec <= 0 {
		maxSec = 20
	}
	proxy := args[3]
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		fmt.Println("000 ")
		return 1
	}
	// GOOS=linux 纯 Go 解析器在安卓上没有 /etc/resolv.conf，DNS
	// 秒挂（真机实测 rc=1 全线同秒失败）。自带解析：直连公共 DNS，
	// 下载域名在 safety 白名单，守护判定放行。
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 4 * time.Second}
			var lastErr error
			for _, dns := range []string{"223.5.5.5:53", "119.29.29.29:53"} {
				conn, err := d.DialContext(ctx, "udp", dns)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: androidRootCAs()},
		DialContext: (&net.Dialer{
			Timeout:  6 * time.Second,
			Resolver: resolver,
		}).DialContext,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: time.Duration(maxSec) * time.Second,
		DisableKeepAlives:     true,
	}
	if proxy != "" && proxy != "-" {
		pu, perr := url.Parse(proxy)
		if perr != nil {
			fmt.Println("000 ")
			return 1
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	remoteIP := ""
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn != nil {
				if ta, ok := info.Conn.RemoteAddr().(*net.TCPAddr); ok {
					remoteIP = ta.IP.String()
				}
			}
		},
	}
	ctx, cancel := context.WithTimeout(
		httptrace.WithClientTrace(context.Background(), trace),
		time.Duration(maxSec)*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		fmt.Println("000 ")
		return 1
	}
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	if len(args) > 4 && args[4] != "" {
		if k, v, ok := strings.Cut(args[4], ":"); ok {
			req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			if r.URL.Scheme != "https" {
				return fmt.Errorf("redirect downgrade blocked")
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fetch error: %v\n", err)
		fmt.Printf("000 %s\n", remoteIP)
		return 1
	}
	defer resp.Body.Close()
	f, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		fmt.Printf("%d %s\n", resp.StatusCode, remoteIP)
		return 1
	}
	_, copyErr := io.Copy(f, io.LimitReader(resp.Body, 8<<20))
	closeErr := f.Close()
	fmt.Printf("%d %s\n", resp.StatusCode, remoteIP)
	if copyErr != nil || closeErr != nil {
		return 1
	}
	return 0
}

// androidRootCAs: 守护以 GOOS=linux 编译，Go 默认 CA 路径在安卓上
// 不存在，TLS 验证全挂（真机 2026-12-13 实测内置下载 rc=1）。
// 手动加载安卓系统证书库；加载不到返回 nil 走 Go 默认。
func androidRootCAs() *x509.CertPool {
	pool := x509.NewCertPool()
	added := 0
	for _, dir := range []string{"/system/etc/security/cacerts", "/apex/com.android.conscrypt/cacerts"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			pem, err := os.ReadFile(dir + "/" + e.Name())
			if err == nil && pool.AppendCertsFromPEM(pem) {
				added++
			}
		}
		if added > 0 {
			break
		}
	}
	if added == 0 {
		return nil
	}
	return pool
}
