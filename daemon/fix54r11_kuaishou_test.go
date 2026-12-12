package main

import "testing"

// fix54r11: 快手刷几个后卡，blocked.log 17:42 p6-plat.wsukwai.com、
// v23-3.kwaicdn.com 被拦。safety 补 *.kwaicdn.com + p*/v*-plat 形态；
// traffic-monitor/adlog/ulog 继续拦；kwaicdn 裸整域进保护表。
func TestFix54r11KuaishouPlatKwaicdn(t *testing.T) {
	dir := t.TempDir()
	writeList(t, dir, "blocklist.txt",
		"p6-plat.wsukwai.com\nv23-3.kwaicdn.com\nv10.kwaicdn.com\n"+
			"traffic-monitor.yximgs.com\nadlog-js.e.kuaishou.com\nulog.gifshow.com\nkwaicdn.com\n")
	writeList(t, dir, "whitelist.txt", "")
	writeList(t, dir, "user_blocklist.txt", "")
	writeList(t, dir, "user_whitelist.txt", "")
	writeList(t, dir, "safety_whitelist.txt",
		"*-plat.wsukwai.com\np*-plat.wsukwai.com\nv*-plat.wsukwai.com\n*.kwaicdn.com\n")
	writeList(t, dir, "doh_hosts.txt", "")
	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	for _, name := range []string{
		"p6-plat.wsukwai.com", "p4-plat.wsukwai.com", "v23-plat.wsukwai.com",
		"v23-3.kwaicdn.com", "v10.kwaicdn.com", "kwaicdn.com",
	} {
		if lm.Blocked(name) {
			t.Errorf("Blocked(%q)=true, want safety exempt", name)
		}
	}
	for _, name := range []string{
		"traffic-monitor.yximgs.com", "adlog-js.e.kuaishou.com", "ulog.gifshow.com",
	} {
		if !lm.Blocked(name) {
			t.Errorf("Blocked(%q)=false, want log/tracking still blocked", name)
		}
	}
	if !isProtectedBareDomain("kwaicdn.com") {
		t.Error("kwaicdn.com not in protectedBareDomains")
	}
}
