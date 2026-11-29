package compiler_test

import (
	"strings"
	"testing"
)

// TestProtoFamilies 单地址族协议变体 tcp4/tcp6/udp4/udp6/icmp4/icmp6。
func TestProtoFamilies(t *testing.T) {
	valid := []struct {
		name string
		src  string
		want string
	}{
		{"tcp4 带端口", "v6-bootstrap off\ntcp4 1.1.1.0/24 -> 22 accept\n", "ip saddr 1.1.1.0/24 meta nfproto ipv4 tcp dport 22 accept"},
		{"tcp6 带端口", "v6-bootstrap off\ntcp6 2001:db8::/32 -> 22 accept\n", "ip6 saddr 2001:db8::/32 meta nfproto ipv6 tcp dport 22 accept"},
		{"udp4 带端口", "v6-bootstrap off\nudp4 1.1.1.1 -> 53 accept\n", "ip saddr 1.1.1.1 meta nfproto ipv4 udp dport 53 accept"},
		{"udp6 带端口", "v6-bootstrap off\nudp6 2001:db8::1 -> 53 accept\n", "ip6 saddr 2001:db8::1 meta nfproto ipv6 udp dport 53 accept"},
		{"tcp4 无端口", "v6-bootstrap off\naccept{\n tcp4 *\n}\ndrop\n", "meta nfproto ipv4 meta l4proto tcp accept"},
		{"icmp4", "v6-bootstrap off\nicmp4 1.1.1.2 accept\n", "ip saddr 1.1.1.2 ip protocol icmp icmp type { echo-request, echo-reply, destination-unreachable, time-exceeded } accept"},
		{"icmp6", "v6-bootstrap off\nicmp6 2001:db8::2 accept\n", "ip6 saddr 2001:db8::2 ip6 nexthdr ipv6-icmp icmpv6 type { echo-request, echo-reply, destination-unreachable, packet-too-big, time-exceeded } accept"},
		{"tcp4 隐式 * 源 + 多端口", "v6-bootstrap off\naccept{\n tcp4 80 443\n}\ndrop\n", "meta nfproto ipv4 tcp dport { 80, 443 } accept"},
		{"双栈 tcp 不加 nfproto", "v6-bootstrap off\ntcp 1.1.1.3 -> 443 accept\n", "ip saddr 1.1.1.3 tcp dport 443 accept"},
		{"裸协议 tcp4（块内）", "v6-bootstrap off\naccept{\n tcp4\n}\ndrop\n", "meta nfproto ipv4 meta l4proto tcp accept"},
		{"裸协议 tcp6（块内）", "v6-bootstrap off\naccept{\n tcp6\n}\ndrop\n", "meta nfproto ipv6 meta l4proto tcp accept"},
		{"裸协议 icmp6（顶层）", "v6-bootstrap off\nicmp6 accept\ndrop\n", "ip6 nexthdr ipv6-icmp icmpv6 type { echo-request, echo-reply, destination-unreachable, packet-too-big, time-exceeded } accept"},
		{"裸协议 tcp（双栈）", "v6-bootstrap off\ntcp accept\ndrop\n", "meta l4proto tcp accept"},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			out := compileOK(t, tc.src)
			if !strings.Contains(string(out), tc.want) {
				t.Fatalf("产物缺少 %q:\n%s", tc.want, out)
			}
		})
	}

	invalid := []struct {
		name string
		src  string
		want string
	}{
		{"tcp4 配 v6 源地址", "tcp4 2001:db8::1 accept\n", "与源地址族不一致"},
		{"tcp6 配 v4 源地址", "tcp6 1.1.1.1 accept\n", "与源地址族不一致"},
		{"tcp4 配 v6 目的地址", "* -> tcp4 [2001:db8::1]:80 accept\n", "与目的地址族不一致"},
		{"icmp4 带端口", "accept{\n icmp4 80\n}\ndrop\n", "不能指定端口"},
		{"icmp6 带端口", "accept{\n icmp6 80\n}\ndrop\n", "不能指定端口"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			list := compileErrors(t, tc.src)
			if !strings.Contains(list.Error(), tc.want) {
				t.Fatalf("期望错误包含 %q，实际: %s", tc.want, list.Error())
			}
		})
	}
}

// TestICMPDiagnosticTypes 验证 icmp/icmp4/icmp6 收紧为 ping/mtr 诊断类型集合及分族展开。
func TestICMPDiagnosticTypes(t *testing.T) {
	const (
		wantV4 = "ip protocol icmp icmp type { echo-request, echo-reply, destination-unreachable, time-exceeded }"
		wantV6 = "ip6 nexthdr ipv6-icmp icmpv6 type { echo-request, echo-reply, destination-unreachable, packet-too-big, time-exceeded }"
	)

	t.Run("双栈icmp拆分为v4与v6", func(t *testing.T) {
		out := string(compileOK(t, "v6-bootstrap off\naccept {\n  icmp\n}\ndrop\n"))
		if strings.Contains(out, "meta l4proto { icmp, ipv6-icmp }") {
			t.Fatalf("不应再生成全量 ICMP 规则：\n%s", out)
		}
		if !strings.Contains(out, wantV4+" accept") || !strings.Contains(out, wantV6+" accept") {
			t.Fatalf("双栈 icmp 应展开为 v4/v6 诊断类型规则：\n%s", out)
		}
	})

	t.Run("单族v4源与目的只生成v4", func(t *testing.T) {
		for _, src := range []string{
			"v6-bootstrap off\naccept {\n  1.1.1.1 -> icmp\n}\ndrop\n",
			"v6-bootstrap off\naccept {\n  * -> icmp 10.0.0.1\n}\ndrop\n",
		} {
			out := string(compileOK(t, src))
			if !strings.Contains(out, wantV4+" accept") {
				t.Fatalf("缺少 IPv4 ICMP 诊断规则：\n%s", out)
			}
			if strings.Contains(out, "icmpv6") {
				t.Fatalf("单族 v4 规则不应生成 icmpv6：\n%s", out)
			}
		}
	})

	t.Run("单族v6源与目的只生成v6", func(t *testing.T) {
		for _, src := range []string{
			"v6-bootstrap off\naccept {\n  2001:db8::1 -> icmp\n}\ndrop\n",
			"v6-bootstrap off\naccept {\n  * -> icmp 2001:db8::2\n}\ndrop\n",
		} {
			out := string(compileOK(t, src))
			if !strings.Contains(out, wantV6+" accept") {
				t.Fatalf("缺少 IPv6 ICMP 诊断规则：\n%s", out)
			}
			if strings.Contains(out, "ip protocol icmp") {
				t.Fatalf("单族 v6 规则不应生成 ip protocol icmp：\n%s", out)
			}
		}
	})

	t.Run("混合命名集合与单族命名集合", func(t *testing.T) {
		mixed := "v6-bootstrap off\nMIXED {\n  1.1.1.1\n  2001:db8::1\n}\naccept {\n  @MIXED -> icmp\n}\ndrop\n"
		out := string(compileOK(t, mixed))
		if !strings.Contains(out, "ip saddr @MIXED_v4 "+wantV4+" accept") ||
			!strings.Contains(out, "ip6 saddr @MIXED_v6 "+wantV6+" accept") {
			t.Fatalf("混合命名集合 + icmp 展开不正确：\n%s", out)
		}

		v4Only := "v6-bootstrap off\nV4ONLY {\n  1.1.1.1\n}\naccept {\n  @V4ONLY -> icmp\n}\ndrop\n"
		outV4 := string(compileOK(t, v4Only))
		if !strings.Contains(outV4, "ip saddr @V4ONLY_v4 "+wantV4+" accept") || strings.Contains(outV4, "icmpv6") {
			t.Fatalf("单族 v4 命名集合 + icmp 展开不正确：\n%s", outV4)
		}
	})
}
