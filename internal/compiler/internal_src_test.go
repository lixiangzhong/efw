package compiler_test

import (
	"strings"
	"testing"
)

// TestNoBuiltinSourceTrust 链首只信任 loopback：不再隐式放行任何来源网段
// （RFC1918 / CGNAT / link-local / IPv6 ULA），内网、Tailscale、容器来源都必须显式写规则。
func TestNoBuiltinSourceTrust(t *testing.T) {
	// v6-bootstrap off 下完全不出现任何内置网段（含 fe80::/10）。
	noV6Out := string(compileOK(t, "v6-bootstrap off\naccept { 8.8.8.8 -> 8080 }\ndrop\n"))
	for _, banned := range []string{
		"100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"fc00::/7", "fe80::/10", "::1",
	} {
		if strings.Contains(noV6Out, banned) {
			t.Fatalf("v6-bootstrap off 下不应出现 %q：\n%s", banned, noV6Out)
		}
	}

	out := string(compileOK(t, "accept { 8.8.8.8 -> 8080 }\ndrop\n"))
	for _, banned := range []string{
		"100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"fc00::/7", "::1",
		"ip6 saddr fe80::/10 accept",
	} {
		if strings.Contains(out, banned) {
			t.Fatalf("不应再内置放行 %q：\n%s", banned, out)
		}
	}
	// fe80::/10 只能出现在收紧后的 DHCPv6 客户端规则中。
	const dhcpv6Rule = "ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept"
	if strings.Count(out, "fe80::/10") != strings.Count(out, dhcpv6Rule) || strings.Count(out, dhcpv6Rule) != 1 {
		t.Fatalf("fe80::/10 应仅出现在唯一一条 DHCPv6 客户端规则中：\n%s", out)
	}
	// 来源放行整行都不应存在（空集合在 nft 里也是语法错误，必须整行省略）。
	for _, banned := range []string{"ip saddr {", "ip6 saddr {"} {
		if strings.Contains(out, banned) {
			t.Fatalf("不应再生成来源放行集合 %q：\n%s", banned, out)
		}
	}

	input := out
	if end := strings.Index(out, "chain forward"); end >= 0 {
		input = out[:end]
	}
	if n := strings.Count(input, `iifname "lo" accept`); n != 1 {
		t.Fatalf("input 链应只有一条 lo 放行，实际 %d：\n%s", n, input)
	}
	loIdx := strings.Index(input, `iifname "lo" accept`)
	ruleIdx := strings.Index(input, "ip saddr 8.8.8.8")
	if loIdx < 0 || ruleIdx < 0 || loIdx > ruleIdx {
		t.Fatalf("lo 放行应位于用户规则之前：\n%s", input)
	}

	fwd := forwardSection([]byte(out))
	if strings.Contains(fwd, `iifname "lo"`) || strings.Contains(fwd, "ip saddr {") || strings.Contains(fwd, "ip6 saddr {") {
		t.Fatalf("forward 链不应有 lo 或来源放行：\n%s", fwd)
	}
}

// TestV6BootstrapInfrastructure v6-bootstrap 除 NDP/DHCPv6 外还要放行 ICMPv6 错误
// （PMTUD 依赖 packet-too-big）与 MLD 查询：链路本地来源不再被隐式信任后，这些是 IPv6 的底座。
func TestV6BootstrapInfrastructure(t *testing.T) {
	out := string(compileOK(t, "accept { 8.8.8.8 -> 8080 }\ndrop\n"))
	for _, want := range []string{
		"destination-unreachable",
		"packet-too-big",
		"time-exceeded",
		"parameter-problem",
		"nd-router-solicit",
		"nd-neighbor-solicit",
		"mld-listener-query",
		"ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("v6-bootstrap 缺少 %q：\n%s", want, out)
		}
	}
	if strings.Contains(out, "udp dport { 546, 547 }") {
		t.Fatalf("DHCPv6 规则不应再无限定放行 546/547：\n%s", out)
	}
}

// TestInvalidStateDrop 验证 ct state invalid drop 仅在 input 链、established auto 且拒绝兜底下注入，
// 并严格位于 established,related 之后、v6-bootstrap 与用户规则之前。
func TestInvalidStateDrop(t *testing.T) {
	for _, fallback := range []string{"drop", "reject"} {
		t.Run("deny_"+fallback, func(t *testing.T) {
			out := string(compileOK(t, "accept { 8.8.8.8 -> 8080 }\n"+fallback+"\n"))
			input := out
			if end := strings.Index(out, "chain forward"); end >= 0 {
				input = out[:end]
			}
			loIdx := strings.Index(input, `iifname "lo" accept`)
			estIdx := strings.Index(input, "ct state established,related accept")
			invIdx := strings.Index(input, "ct state invalid drop")
			v6Idx := strings.Index(input, "# auto: IPv6 基础设施")
			userIdx := strings.Index(input, "ip saddr 8.8.8.8")
			if loIdx < 0 || estIdx < 0 || invIdx < 0 || v6Idx < 0 || userIdx < 0 {
				t.Fatalf("缺少期望规则：\n%s", input)
			}
			if !(loIdx < estIdx && estIdx < invIdx && invIdx < v6Idx && v6Idx < userIdx) {
				t.Fatalf("规则顺序不正确：\n%s", input)
			}
			if strings.Contains(forwardSection([]byte(out)), "ct state invalid drop") {
				t.Fatalf("forward 链不应注入 ct state invalid drop：\n%s", out)
			}
		})
	}

	t.Run("established_off", func(t *testing.T) {
		out := string(compileOK(t, "established off\naccept { 8.8.8.8 -> 8080 }\ndrop\n"))
		if strings.Contains(out, "ct state invalid drop") {
			t.Fatalf("established off 下不应注入 ct state invalid drop：\n%s", out)
		}
	})

	t.Run("fallback_accept", func(t *testing.T) {
		out := string(compileOK(t, "drop { 2.2.2.2 -> 22 }\naccept\n"))
		if strings.Contains(out, "ct state invalid drop") {
			t.Fatalf("accept 兜底下不应注入 ct state invalid drop：\n%s", out)
		}
	})
}
