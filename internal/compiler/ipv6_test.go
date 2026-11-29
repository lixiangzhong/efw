package compiler_test

import (
	"strings"
	"testing"

	"github.com/lixiangzhong/efw/internal/compiler"
	"github.com/lixiangzhong/efw/internal/errs"
)

// TestIPv6OffBlocking 验证 ipv6 off 注入真实 IPv6 拦截规则，且位于 lo 与 established,related 之后、用户规则之前。
func TestIPv6OffBlocking(t *testing.T) {
	t.Run("default_established_and_deny_fallback", func(t *testing.T) {
		out := string(compileOK(t, "ipv6 off\naccept { 1.1.1.1 -> 80 }\ndrop\n"))
		input := out
		if end := strings.Index(out, "chain forward"); end >= 0 {
			input = out[:end]
		}

		loIdx := strings.Index(input, `iifname "lo" accept`)
		estIdx := strings.Index(input, "ct state established,related accept")
		v6DropIdx := strings.Index(input, "meta nfproto ipv6 drop")
		userIdx := strings.Index(input, "ip saddr 1.1.1.1")
		if loIdx < 0 || estIdx < 0 || v6DropIdx < 0 || userIdx < 0 {
			t.Fatalf("input 链缺少期望规则：\n%s", input)
		}
		if !(loIdx < estIdx && estIdx < v6DropIdx && v6DropIdx < userIdx) {
			t.Fatalf("input 链规则顺序不正确：\n%s", input)
		}
		if !strings.Contains(input, "# auto: 禁用 IPv6") {
			t.Fatalf("input 链缺少禁用 IPv6 注释：\n%s", input)
		}
		for _, banned := range []string{"nd-neighbor-solicit", "mld-listener-query", "udp sport 547"} {
			if strings.Contains(out, banned) {
				t.Fatalf("ipv6 off 下不应注入基础设施放行 %q：\n%s", banned, out)
			}
		}

		fwd := forwardSection([]byte(out))
		fwdEst := strings.Index(fwd, "ct state established,related accept")
		fwdV6Drop := strings.Index(fwd, "ct status dnat meta nfproto ipv6 drop")
		fwdUser := strings.Index(fwd, "ct status dnat ip saddr 1.1.1.1")
		if fwdEst < 0 || fwdV6Drop < 0 || fwdUser < 0 || !(fwdEst < fwdV6Drop && fwdV6Drop < fwdUser) {
			t.Fatalf("forward 链未正确注入禁用 IPv6 规则：\n%s", fwd)
		}
	})

	t.Run("established_off", func(t *testing.T) {
		out := string(compileOK(t, "established off\nipv6 off\naccept { 1.1.1.1 -> 80 }\ndrop\n"))
		input := out[:strings.Index(out, "chain forward")]
		loIdx := strings.Index(input, `iifname "lo" accept`)
		v6DropIdx := strings.Index(input, "meta nfproto ipv6 drop")
		userIdx := strings.Index(input, "ip saddr 1.1.1.1")
		if loIdx < 0 || v6DropIdx < 0 || userIdx < 0 || !(loIdx < v6DropIdx && v6DropIdx < userIdx) {
			t.Fatalf("established off + ipv6 off 顺序错误：\n%s", input)
		}
		if strings.Contains(out, "ct state established,related accept") {
			t.Fatalf("established off 下不应注入状态放行：\n%s", out)
		}
	})

	t.Run("accept_fallback_still_blocks_ipv6_without_W2", func(t *testing.T) {
		src := "ipv6 off\ndrop { 2.2.2.2 -> 22 }\naccept\n"
		outBytes, warns, err := compiler.Compile([]byte(src), testOptions("<test>"))
		if err != nil {
			t.Fatalf("编译失败: %v", err)
		}
		out := string(outBytes)
		if !strings.Contains(out, "meta nfproto ipv6 drop") || !strings.Contains(out, "ct status dnat meta nfproto ipv6 drop") {
			t.Fatalf("accept 兜底下 ipv6 off 仍应拦截 IPv6：\n%s", out)
		}
		var hasW3 bool
		for _, w := range warns {
			if w.Code == errs.CodeIPv6Idle {
				t.Fatalf("ipv6 off 不应触发 W2 告警: %v", warns)
			}
			if w.Code == errs.CodeFallbackAccept {
				hasW3 = true
			}
		}
		if !hasW3 {
			t.Fatalf("accept 兜底应触发 W3 告警，实际: %v", warns)
		}
	})
}

// TestIPv6OffSkipsDualStackIPv6Expansion 验证 ipv6 off 下双栈原语（private/icmp/混合集/masquerade）只生成 IPv4 产物。
func TestIPv6OffSkipsDualStackIPv6Expansion(t *testing.T) {
	src := `ipv6 off

MIXED {
    1.1.1.1
    2001:db8::1
}

masquerade {
    private -> eth0
}

accept {
    private
    icmp
    @MIXED -> 443
}

drop
`
	out := string(compileOK(t, src))
	for _, want := range []string{
		"set private4 {",
		"set MIXED_v4 {",
		"ip saddr @private4 oifname \"eth0\" masquerade",
		"ip saddr @private4 accept",
		"ip protocol icmp icmp type { echo-request, echo-reply, destination-unreachable, time-exceeded } accept",
		"ip saddr @MIXED_v4 meta l4proto { tcp, udp } th dport 443 accept",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("ipv6 off 缺少 IPv4 产物 %q：\n%s", want, out)
		}
	}
	for _, banned := range []string{"private6", "MIXED_v6", "icmpv6", "ip6 saddr"} {
		if strings.Contains(out, banned) {
			t.Fatalf("ipv6 off 不应展开 IPv6 产物 %q：\n%s", banned, out)
		}
	}
}

// TestIPv6OffRejectsExplicitIPv6 验证 ipv6 off 下显式 IPv6 规则报 E102，旧指令 v6-bootstrap 报 E100。
func TestIPv6OffRejectsExplicitIPv6(t *testing.T) {
	cases := []struct {
		name string
		src  string
		code string
		want string
	}{
		{"显式v6源地址", "ipv6 off\naccept { 2001:db8::1 -> 80 }\ndrop\n", errs.CodeSemantic, "ipv6 off 下不允许 IPv6 源地址"},
		{"显式v6目的地址", "ipv6 off\naccept { * -> [2001:db8::2]:80 }\ndrop\n", errs.CodeSemantic, "ipv6 off 下不允许 IPv6 目的地址"},
		{"单栈tcp6", "ipv6 off\naccept { tcp6 80 }\ndrop\n", errs.CodeSemantic, "ipv6 off 下不允许单栈 IPv6 协议 tcp6"},
		{"单栈udp6", "ipv6 off\naccept { udp6 53 }\ndrop\n", errs.CodeSemantic, "ipv6 off 下不允许单栈 IPv6 协议 udp6"},
		{"单栈icmp6", "ipv6 off\naccept { icmp6 }\ndrop\n", errs.CodeSemantic, "ipv6 off 下不允许单栈 IPv6 协议 icmp6"},
		{"纯v6命名集合引用", "ipv6 off\nV6ONLY {\n  2001:db8::1\n}\naccept { @V6ONLY }\ndrop\n", errs.CodeSemantic, "ipv6 off 下不允许 IPv6 源地址或纯 IPv6 命名集合"},
		{"masquerade v6源", "ipv6 off\nmasquerade {\n  2001:db8::/32 -> eth0\n}\ndrop\n", errs.CodeSemantic, "ipv6 off 下不允许 IPv6 masquerade 源地址"},
		{"dnat v6源", "ipv6 off\ndnat {\n  2001:db8::1 -> 8080\n}\ndrop\n", errs.CodeSemantic, "ipv6 off 下不允许 IPv6 dnat 源地址"},
		{"dnat tcp6", "ipv6 off\ndnat {\n  tcp6 80 -> 8080\n}\ndrop\n", errs.CodeSemantic, "ipv6 off 下不允许单栈 IPv6 协议 tcp6"},
		{"dnat v6目标", "ipv6 off\ndnat {\n  tcp 8443 -> [2001:db8::5]:8443\n}\ndrop\n", errs.CodeSemantic, "ipv6 off 下不允许 IPv6 dnat 目标地址"},
		{"旧指令v6-bootstrap off", "v6-bootstrap off\naccept { 1.1.1.1 }\ndrop\n", errs.CodeDirective, "v6-bootstrap 指令已移除"},
		{"旧指令v6-bootstrap auto", "v6-bootstrap auto\naccept { 1.1.1.1 }\ndrop\n", errs.CodeDirective, "v6-bootstrap 指令已移除"},
		{"块内v6-bootstrap", "accept {\n  v6-bootstrap off\n}\ndrop\n", errs.CodeDirective, "指令不能出现在块内"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			list := compileErrorsRaw(t, tc.src)
			if !strings.Contains(list.Error(), tc.code) || !strings.Contains(list.Error(), tc.want) {
				t.Fatalf("期望 %s 包含 %q，实际: %s", tc.code, tc.want, list.Error())
			}
		})
	}
}
