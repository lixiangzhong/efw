package compiler_test

import (
	"strings"
	"testing"

	"github.com/lixiangzhong/efw/internal/compiler"
	"github.com/lixiangzhong/efw/internal/ir"
)

// TestApplyHooksParsing 验证 pre-apply / post-apply 的多行、单行、多块拼接与原始内容保留，
// 同时确保钩子块不改变 compile 输出的 nft ruleset。
func TestApplyHooksParsing(t *testing.T) {
	src := `ipv6 off

pre-apply { # 块头注释
    # 整行注释应忽略
    sysctl -w net.ipv4.ip_forward=1
    sed 's#a#b#' /etc/foo > /dev/null
}

accept {
    1.1.1.1 -> 80
}

drop

PRE-APPLY { awk '{print $1}' /etc/hosts >/dev/null || true }
post-apply {
    nft list table inet efw > /etc/nftables.d/efw.nft
}
post-apply { echo "done#1" }
`
	res, err := compiler.CompileFull([]byte(src), testOptions("hooks.acl"))
	if err != nil {
		t.Fatalf("编译失败: %v", err)
	}

	wantPre := []ir.HookCmd{
		{Line: 5, Command: "sysctl -w net.ipv4.ip_forward=1"},
		{Line: 6, Command: "sed 's#a#b#' /etc/foo > /dev/null"},
		{Line: 15, Command: "awk '{print $1}' /etc/hosts >/dev/null || true"},
	}
	wantPost := []ir.HookCmd{
		{Line: 17, Command: "nft list table inet efw > /etc/nftables.d/efw.nft"},
		{Line: 19, Command: `echo "done#1"`},
	}
	assertHookList(t, "PreApply", res.Hooks.PreApply, wantPre)
	assertHookList(t, "PostApply", res.Hooks.PostApply, wantPost)

	// 含钩子的编译产物与不含钩子（去注释）完全等价。
	withoutHooks := "ipv6 off\naccept {\n 1.1.1.1 -> 80\n}\ndrop\n"
	plain, _, err := compiler.Compile([]byte(withoutHooks), testOptions("plain.acl"))
	if err != nil {
		t.Fatalf("对照编译失败: %v", err)
	}
	if stripComments(res.Ruleset) != stripComments(plain) {
		t.Fatalf("钩子块不应影响 ruleset 产物\n--- with ---\n%s\n--- without ---\n%s",
			stripComments(res.Ruleset), stripComments(plain))
	}
}

func assertHookList(t *testing.T, name string, got, want []ir.HookCmd) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s 长度不符: got %d (%v), want %d (%v)", name, len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%s[%d] 不符: got %+v, want %+v", name, i, got[i], want[i])
		}
	}
}

// TestApplyHooksErrors 覆盖 pre-apply / post-apply 的语法、嵌套与位置错误。
func TestApplyHooksErrors(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{"空多行 pre-apply", "pre-apply {\n# 只有注释\n}\ndrop\n", "pre-apply 块内至少需要一条命令"},
		{"空多行 post-apply", "post-apply {\n}\ndrop\n", "post-apply 块内至少需要一条命令"},
		{"空单行 pre-apply", "pre-apply { }\ndrop\n", "pre-apply 块内至少需要一条命令"},
		{"空单行 post-apply", "post-apply {}\ndrop\n", "post-apply 块内至少需要一条命令"},
		{"未闭合 pre-apply", "pre-apply {\necho 1\n", "块未闭合"},
		{"单行缺闭合", "pre-apply { echo 1\ndrop\n", "缺少闭合 }"},
		{"单行 } 后多余内容", "post-apply { echo 1 } extra\ndrop\n", "} 后只能跟空白或 # 注释"},
		{"写在动作块内（多行）", "accept {\n  pre-apply {\n    echo 1\n  }\n}\ndrop\n", "pre-apply 不能嵌套在其他块内"},
		{"写在动作块内（单行）", "accept {\n  post-apply { echo 1 }\n}\ndrop\n", "post-apply 不能嵌套在其他块内"},
		{"写在动作块内（无花括号）", "accept {\n  pre-apply echo 1\n}\ndrop\n", "不能写在动作块内"},
		{"块外无花括号", "pre-apply echo 1\ndrop\n", "是独立块"},
		{"指令出现在钩子块之后", "pre-apply { echo 1 }\nipv6 off\ndrop\n", "必须位于所有规则之前"},
		{"masquerade 出接口不能用 pre-apply", "masquerade { pre-apply }\ndrop\n", "关键字"},
		{"masquerade 出接口不能用 post-apply", "masquerade { post-apply }\ndrop\n", "关键字"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			list := compileErrorsRaw(t, tc.src)
			if !strings.Contains(list.Error(), tc.want) {
				t.Fatalf("期望错误包含 %q，实际: %s", tc.want, list.Error())
			}
		})
	}
}

// TestApplyHooksInlineBraceBoundary 单行钩子块以「其后仅剩空白或 # 注释」的第一个 } 定界：
// 命令与引号内的 } 照常保留，行尾注释里的 } 不能被并进命令（否则会静默执行与书写不一致的命令）。
func TestApplyHooksInlineBraceBoundary(t *testing.T) {
	cases := []struct {
		name    string
		hook    string
		wantCmd string
	}{
		{"行尾注释含 }", "post-apply { echo 1 } # }", "echo 1"},
		{"命令内含引号 }", `post-apply { awk -F'}' '{print $1}' /tmp/awk-in }`, `awk -F'}' '{print $1}' /tmp/awk-in`},
		{"命令内含引号 } 且带行尾注释", `post-apply { echo '}' } # done }`, `echo '}'`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := tc.hook + "\naccept { 1.1.1.1 -> 80 }\ndrop\n"
			res, err := compiler.CompileFull([]byte(src), testOptions("hook-brace.acl"))
			if err != nil {
				t.Fatalf("编译失败: %v", err)
			}
			if len(res.Hooks.PostApply) != 1 {
				t.Fatalf("PostApply 数量不符: %+v", res.Hooks.PostApply)
			}
			if got := res.Hooks.PostApply[0].Command; got != tc.wantCmd {
				t.Fatalf("命令不符: got %q, want %q", got, tc.wantCmd)
			}
		})
	}
}
