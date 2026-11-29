package legacy_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lixiangzhong/efw/internal/legacy"
)

// TestNft08Rendering 验证 nft 0.8 的两个方言差异：数字 priority、拆分 th dport。
func TestNft08Rendering(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(goldenDir, "04_anyproto_ports.acl"))
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := legacy.Compile(src, testOptions("testdata/golden/04_anyproto_ports.acl"))
	if err != nil {
		t.Fatalf("编译失败: %v", err)
	}
	text := string(out)
	if !strings.Contains(text, "priority -99;") {
		t.Fatalf("应使用数字 priority:\n%s", text)
	}
	if strings.Contains(text, "th dport") {
		t.Fatalf("不应出现 th dport:\n%s", text)
	}
	if !strings.Contains(text, "tcp dport") || !strings.Contains(text, "udp dport") {
		t.Fatalf("省略协议的端口规则应拆成 tcp/udp 两条:\n%s", text)
	}
}

// TestMasqueradeRejected nft 0.8 不支持 inet 族 NAT，masquerade 直接报 E102。
func TestMasqueradeRejected(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(goldenDir, "35_masquerade.acl"))
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = legacy.Compile(src, testOptions("testdata/golden/35_masquerade.acl"))
	if err == nil {
		t.Fatal("应拒绝 masquerade")
	}
	if !strings.Contains(err.Error(), "E102") || !strings.Contains(err.Error(), "masquerade") {
		t.Fatalf("错误码/信息不符: %v", err)
	}
}

// TestDnatRejected nft 0.8 不支持 inet 族 NAT，dnat/redirect 直接报 E102。
func TestDnatRejected(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(goldenDir, "39_dnat.acl"))
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = legacy.Compile(src, testOptions("testdata/golden/39_dnat.acl"))
	if err == nil {
		t.Fatal("应拒绝 dnat")
	}
	if !strings.Contains(err.Error(), "E102") || !strings.Contains(err.Error(), "dnat") {
		t.Fatalf("错误码/信息不符: %v", err)
	}
}

// TestForwardDNAT forward 链仍使用 ct status dnat 与 ct original。
func TestForwardDNAT(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(goldenDir, "01_basic.acl"))
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := legacy.Compile(src, testOptions("testdata/golden/01_basic.acl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ct status dnat", "ct original proto-dst"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("产物缺少 %q:\n%s", want, out)
		}
	}
}

// TestV6BootstrapDHCPv6 nft 0.8 产物的 v6-bootstrap DHCPv6 同样收紧为链路本地客户端接收。
func TestV6BootstrapDHCPv6(t *testing.T) {
	out, _, err := legacy.Compile([]byte("accept { 1.1.1.1 -> 80 }\ndrop\n"), testOptions("test.acl"))
	if err != nil {
		t.Fatalf("编译失败: %v", err)
	}
	text := string(out)
	const want = "ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept"
	if !strings.Contains(text, want) {
		t.Fatalf("缺少收紧后的 DHCPv6 规则 %q:\n%s", want, text)
	}
	if strings.Contains(text, "udp dport { 546, 547 }") {
		t.Fatalf("不应再无限定放行 546/547:\n%s", text)
	}
}

// TestInvalidStateDrop 验证 nft 0.8 产物仅在 input 链、established auto 且拒绝兜底下注入 ct state invalid drop。
func TestInvalidStateDrop(t *testing.T) {
	out, _, err := legacy.Compile([]byte("accept { 1.1.1.1 -> 80 }\ndrop\n"), testOptions("test.acl"))
	if err != nil {
		t.Fatalf("编译失败: %v", err)
	}
	text := string(out)
	input := text
	if end := strings.Index(text, "chain forward"); end >= 0 {
		input = text[:end]
	}
	estIdx := strings.Index(input, "ct state established,related accept")
	invIdx := strings.Index(input, "ct state invalid drop")
	v6Idx := strings.Index(input, "# auto: IPv6 基础设施")
	if estIdx < 0 || invIdx < 0 || v6Idx < 0 || !(estIdx < invIdx && invIdx < v6Idx) {
		t.Fatalf("input 链缺少或错位 ct state invalid drop:\n%s", input)
	}
	if end := strings.Index(text, "chain forward"); end >= 0 && strings.Contains(text[end:], "ct state invalid drop") {
		t.Fatalf("forward 链不应注入 ct state invalid drop:\n%s", text[end:])
	}

	for _, tc := range []struct {
		name string
		src  string
	}{
		{"established_off", "established off\naccept { 1.1.1.1 -> 80 }\ndrop\n"},
		{"fallback_accept", "drop { 2.2.2.2 -> 22 }\naccept\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _, err := legacy.Compile([]byte(tc.src), testOptions("test.acl"))
			if err != nil {
				t.Fatalf("编译失败: %v", err)
			}
			if strings.Contains(string(out), "ct state invalid drop") {
				t.Fatalf("%s 下不应注入 ct state invalid drop:\n%s", tc.name, out)
			}
		})
	}
}

// TestICMPDiagnosticTypes 验证 nft 0.8 产物对 icmp/icmp4/icmp6 同样收紧为 ping/mtr 诊断类型集合。
func TestICMPDiagnosticTypes(t *testing.T) {
	const (
		wantV4 = "ip protocol icmp icmp type { echo-request, echo-reply, destination-unreachable, time-exceeded }"
		wantV6 = "ip6 nexthdr ipv6-icmp icmpv6 type { echo-request, echo-reply, destination-unreachable, packet-too-big, time-exceeded }"
	)

	out, _, err := legacy.Compile([]byte("v6-bootstrap off\naccept {\n  icmp\n  1.1.1.1 -> icmp\n  icmp4 *\n  icmp6 *\n}\ndrop\n"), testOptions("test.acl"))
	if err != nil {
		t.Fatalf("编译失败: %v", err)
	}
	text := string(out)
	if strings.Contains(text, "meta l4proto { icmp, ipv6-icmp }") {
		t.Fatalf("不应再生成全量 ICMP 规则:\n%s", text)
	}
	for _, want := range []string{
		wantV4 + " accept",
		wantV6 + " accept",
		"ip saddr 1.1.1.1 " + wantV4 + " accept",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("缺少期望产物 %q:\n%s", want, text)
		}
	}
}
