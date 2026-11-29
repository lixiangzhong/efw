//go:build linux

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// requireIntegration 在 CI（EFW_REQUIRE_INTEGRATION=1）里把「跳过」升级为失败，
// 避免集成测试因为缺少权限而静默不跑、CI 却显示绿灯。
func requireIntegration(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("EFW_REQUIRE_INTEGRATION") != "" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

// TestApplyRealNft 在独立网络命名空间里用真实 nft 跑 apply 全链路：
// nft -c 校验 → pre-apply（此时表还不存在）→ nft -f 原子应用 → post-apply（表已存在），
// 再验证二次 apply 覆盖与 --no-hooks。
//
// 需要 root（CAP_SYS_ADMIN 建 netns + CAP_NET_ADMIN 操作 nftables）与 nft 命令；
// 不满足时跳过。本机跑法：sudo -E go test ./cmd/efw -run TestApplyRealNft -v
func TestApplyRealNft(t *testing.T) {
	if os.Geteuid() != 0 {
		requireIntegration(t, "需要 root：sudo -E go test ./cmd/efw -run TestApplyRealNft -v")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		requireIntegration(t, "未找到 nft 命令，跳过真实内核集成测试")
	}
	// 独立 netns：规则只影响本进程及子进程，不碰宿主的网络与既有规则。
	if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
		requireIntegration(t, "无法创建网络命名空间（需要 CAP_SYS_ADMIN）：%v", err)
	}
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "inet", "efw").Run() })

	tracePath := filepath.Join(t.TempDir(), "trace.log")
	t.Setenv("HOOK_TRACE", tracePath)

	// 钩子在 apply 前后各查一次表是否存在，用来证明执行顺序而不只是执行过。
	aclPath := writeACL(t, `ipv6 off
pre-apply { if nft list table inet efw >/dev/null 2>&1; then echo pre=exists; else echo pre=absent; fi >> "$HOOK_TRACE" }
accept { 1.1.1.1 -> 80 }
drop
post-apply { if nft list table inet efw >/dev/null 2>&1; then echo post=exists; else echo post=absent; fi >> "$HOOK_TRACE" }
`)

	t.Run("首次下发", func(t *testing.T) {
		runApply(t, aclPath, false)
		if got, want := readFileOrEmpty(t, tracePath), "pre=absent\npost=exists\n"; got != want {
			t.Fatalf("钩子顺序不符\n--- got ---\n%s--- want ---\n%s", got, want)
		}
		listing := nftList(t)
		if !strings.Contains(listing, "chain input") {
			t.Fatalf("规则未真正下发，nft list 输出:\n%s", listing)
		}
	})

	t.Run("二次下发覆盖同名表", func(t *testing.T) {
		runApply(t, aclPath, false)
		// 覆盖时表已存在：pre-apply 能看到旧表，说明走的是同一批次 delete+create 而非新建表报错。
		if got, want := readFileOrEmpty(t, tracePath),
			"pre=absent\npost=exists\npre=exists\npost=exists\n"; got != want {
			t.Fatalf("二次 apply 钩子顺序不符\n--- got ---\n%s--- want ---\n%s", got, want)
		}
		if got := strings.Count(nftList(t), "table inet efw"); got != 1 {
			t.Fatalf("table 应只有一份，实际 %d 份", got)
		}
	})

	t.Run("--no-hooks 跳过钩子仍下发", func(t *testing.T) {
		before := readFileOrEmpty(t, tracePath)
		failing := writeACL(t, `ipv6 off
pre-apply { echo should-not-run; exit 1 }
accept { 1.1.1.1 -> 80 }
drop
`)
		runApply(t, failing, true)
		if got := readFileOrEmpty(t, tracePath); got != before {
			t.Fatalf("--no-hooks 不应执行钩子\n--- got ---\n%s", got)
		}
		if !strings.Contains(nftList(t), "chain input") {
			t.Fatal("--no-hooks 仍应下发规则")
		}
	})
}

// runApply 跑一次真实 apply，断言退出码与静默语义。
func runApply(t *testing.T, aclPath string, noHooks bool) {
	t.Helper()
	args := []string{"apply"}
	if noHooks {
		args = append(args, "--no-hooks")
	}
	args = append(args, aclPath)
	var stdout, stderr bytes.Buffer
	if exit := run(args, strings.NewReader(""), &stdout, &stderr); exit != 0 {
		t.Fatalf("%v 失败: exit=%d stderr:\n%s", args, exit, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("apply 成功应静默，stdout:\n%s", stdout.String())
	}
}

// nftList 返回当前 netns 里 efw 表的完整定义。
func nftList(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("nft", "list", "table", "inet", "efw").CombinedOutput()
	if err != nil {
		t.Fatalf("nft list 失败: %v\n%s", err, out)
	}
	return string(out)
}
