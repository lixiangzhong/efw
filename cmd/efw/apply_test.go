package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeNftScript 是测试用 nft 替身：记录调用、模拟校验/查询/应用。
const fakeNftScript = `#!/bin/sh
log="${FAKE_NFT_LOG:?}"
printf '%s\n' "$*" >> "$log"
if [ "$1" = "list" ]; then
  if [ "${FAKE_NFT_EXISTS:-0}" = "1" ]; then
    echo "table inet ${FAKE_NFT_TABLE:-efw}"
  fi
  exit 0
fi
if [ "$1" = "-c" ]; then
  cat > "${FAKE_NFT_CHECK_IN:-/dev/null}"
  if [ "${FAKE_NFT_CHECK_EXIT:-0}" != "0" ]; then
    echo "netlink: Error: cache initialization failed: Operation not permitted" >&2
    exit 1
  fi
  exit 0
fi
if [ "$1" = "-f" ]; then
  cat > "${FAKE_NFT_APPLY_IN:?}"
  if [ "${FAKE_NFT_APPLY_EXIT:-0}" != "0" ]; then
    echo "boom: nft apply failed" >&2
    exit 1
  fi
  exit 0
fi
exit 0
`

type fakeNft struct {
	dir string
	log string
}

// newFakeNft 创建 fake nft，并把测试进程的 PATH 指向它。
func newFakeNft(t *testing.T) fakeNft {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(fakeNftScript), 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "calls.log")
	t.Setenv("PATH", dir+":/bin:/usr/bin")
	t.Setenv("FAKE_NFT_LOG", logPath)
	t.Setenv("FAKE_NFT_APPLY_IN", filepath.Join(dir, "apply.stdin"))
	t.Setenv("FAKE_NFT_CHECK_IN", filepath.Join(dir, "check.stdin"))
	return fakeNft{dir: dir, log: logPath}
}

func writeACL(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.acl")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func readFileOrEmpty(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}

// TestApplyCreateAndOverwrite 首次创建 vs 已存在时覆盖（delete+create 批次）。
func TestApplyCreateAndOverwrite(t *testing.T) {
	aclPath := writeACL(t, validACL)

	t.Run("首次创建", func(t *testing.T) {
		nft := newFakeNft(t)
		t.Setenv("FAKE_NFT_EXISTS", "0")
		var stdout, stderr bytes.Buffer
		exit := run([]string{"apply", aclPath}, strings.NewReader(""), &stdout, &stderr)
		if exit != 0 {
			t.Fatalf("退出码 = %d, stderr:\n%s", exit, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Fatalf("apply 不应写 stdout，实际:\n%s", stdout.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("apply 成功时应静默，stderr:\n%s", stderr.String())
		}
		applyIn := readFileOrEmpty(t, os.Getenv("FAKE_NFT_APPLY_IN"))
		if !strings.Contains(applyIn, "table inet efw {") {
			t.Fatalf("apply 输入缺少 table:\n%s", applyIn)
		}
		if strings.HasPrefix(applyIn, "delete table") {
			t.Fatalf("首次创建不应 delete table:\n%s", applyIn)
		}
		calls := readFileOrEmpty(t, nft.log)
		if !strings.Contains(calls, "-c -f /dev/stdin") || !strings.Contains(calls, "-f /dev/stdin") ||
			!strings.Contains(calls, "list tables") {
			t.Fatalf("nft 调用序列不符:\n%s", calls)
		}
	})

	t.Run("已存在则覆盖", func(t *testing.T) {
		newFakeNft(t)
		t.Setenv("FAKE_NFT_EXISTS", "1")
		var stdout, stderr bytes.Buffer
		exit := run([]string{"apply", aclPath}, strings.NewReader(""), &stdout, &stderr)
		if exit != 0 {
			t.Fatalf("退出码 = %d, stderr:\n%s", exit, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("apply 成功时应静默，stderr:\n%s", stderr.String())
		}
		applyIn := readFileOrEmpty(t, os.Getenv("FAKE_NFT_APPLY_IN"))
		if !strings.HasPrefix(applyIn, "delete table inet efw\n") {
			t.Fatalf("覆盖时应先 delete table:\n%s", applyIn)
		}
		checkIn := readFileOrEmpty(t, os.Getenv("FAKE_NFT_CHECK_IN"))
		if checkIn != applyIn {
			t.Fatalf("校验批次应与应用批次一致\n--- check ---\n%s\n--- apply ---\n%s", checkIn, applyIn)
		}
		if strings.Count(applyIn, "table inet efw {") != 1 {
			t.Fatalf("apply 输入应只有一份 table 定义:\n%s", applyIn)
		}
	})
}

// TestApplyFailures apply 的环境/执行失败路径。
func TestApplyFailures(t *testing.T) {
	aclPath := writeACL(t, validACL)

	t.Run("nft 不存在", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		var stdout, stderr bytes.Buffer
		exit := run([]string{"apply", aclPath}, strings.NewReader(""), &stdout, &stderr)
		if exit != 2 || !strings.Contains(stderr.String(), "E104") ||
			!strings.Contains(stderr.String(), "找不到 nft") {
			t.Fatalf("exit=%d stderr:\n%s", exit, stderr.String())
		}
	})

	t.Run("权限/校验失败", func(t *testing.T) {
		newFakeNft(t)
		t.Setenv("FAKE_NFT_CHECK_EXIT", "1")
		var stdout, stderr bytes.Buffer
		exit := run([]string{"apply", aclPath}, strings.NewReader(""), &stdout, &stderr)
		if exit != 2 || !strings.Contains(stderr.String(), "E104") ||
			!strings.Contains(stderr.String(), "需要 root 或 CAP_NET_ADMIN") {
			t.Fatalf("exit=%d stderr:\n%s", exit, stderr.String())
		}
	})

	t.Run("nft 应用失败", func(t *testing.T) {
		newFakeNft(t)
		t.Setenv("FAKE_NFT_APPLY_EXIT", "1")
		var stdout, stderr bytes.Buffer
		exit := run([]string{"apply", aclPath}, strings.NewReader(""), &stdout, &stderr)
		if exit != 2 || !strings.Contains(stderr.String(), "E104") ||
			!strings.Contains(stderr.String(), "旧表保持不变") ||
			!strings.Contains(stderr.String(), "boom") {
			t.Fatalf("exit=%d stderr:\n%s", exit, stderr.String())
		}
	})

	t.Run("编译失败不应用规则", func(t *testing.T) {
		badPath := writeACL(t, "ipv6 off\naccept { 1.1.1.1 -> tcp *:80 }\n") // 缺少兜底
		nft := newFakeNft(t)
		var stdout, stderr bytes.Buffer
		exit := run([]string{"apply", badPath}, strings.NewReader(""), &stdout, &stderr)
		if exit != 1 || !strings.Contains(stderr.String(), "E100") {
			t.Fatalf("exit=%d stderr:\n%s", exit, stderr.String())
		}
		// 编译失败时不应调用 nft。
		if calls := readFileOrEmpty(t, nft.log); calls != "" {
			t.Fatalf("编译失败时不应调用 nft:\n%s", calls)
		}
	})

	t.Run("apply 拒绝 -o", func(t *testing.T) {
		newFakeNft(t)
		var stdout, stderr bytes.Buffer
		exit := run([]string{"apply", "-o", "/tmp/x.nft", aclPath}, strings.NewReader(""), &stdout, &stderr)
		if exit != 2 || !strings.Contains(stderr.String(), "E103") {
			t.Fatalf("exit=%d stderr:\n%s", exit, stderr.String())
		}
	})
}

// TestApplyFromStdinAndFileFlag stdin 与 -f 两种入口。
func TestApplyFromStdinAndFileFlag(t *testing.T) {
	aclPath := writeACL(t, validACL)

	t.Run("-f 指定文件", func(t *testing.T) {
		newFakeNft(t)
		var stdout, stderr bytes.Buffer
		exit := run([]string{"apply", "-f", aclPath}, strings.NewReader(""), &stdout, &stderr)
		if exit != 0 {
			t.Fatalf("exit=%d stderr:\n%s", exit, stderr.String())
		}
	})

	t.Run("stdin 输入", func(t *testing.T) {
		newFakeNft(t)
		var stdout, stderr bytes.Buffer
		exit := run([]string{"apply"}, strings.NewReader(validACL), &stdout, &stderr)
		if exit != 0 {
			t.Fatalf("exit=%d stderr:\n%s", exit, stderr.String())
		}
	})
}

// TestApplyHooksLifecycle 验证 pre-apply / post-apply 的执行顺序、fail-fast、|| true 与非 apply 模式隔离。
func TestApplyHooksLifecycle(t *testing.T) {
	t.Run("完整执行顺序", func(t *testing.T) {
		nft := newFakeNft(t)
		t.Setenv("FAKE_NFT_EXISTS", "0")
		tracePath := filepath.Join(t.TempDir(), "trace.log")
		t.Setenv("HOOK_TRACE", tracePath)

		// fake nft 同时把 -c 与 -f 记录到 HOOK_TRACE，验证精确顺序：
		// nft -c → pre-apply(1,2) → nft -f → post-apply(1,2)
		hookNft := `#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_NFT_LOG"
if [ "$1" = "list" ]; then exit 0; fi
if [ "$1" = "-c" ]; then cat >/dev/null; printf 'nft-check\n' >> "$HOOK_TRACE"; exit 0; fi
if [ "$1" = "-f" ]; then cat >"${FAKE_NFT_APPLY_IN:?}"; printf 'nft-apply\n' >> "$HOOK_TRACE"; exit 0; fi
exit 0
`
		if err := os.WriteFile(filepath.Join(nft.dir, "nft"), []byte(hookNft), 0o755); err != nil {
			t.Fatal(err)
		}

		src := `ipv6 off
pre-apply {
    printf 'pre-1\n' >> "$HOOK_TRACE"
    printf 'pre-2\n' >> "$HOOK_TRACE"
}
accept { 1.1.1.1 -> 80 }
drop
post-apply { printf 'post-1\n' >> "$HOOK_TRACE" }
post-apply {
    printf 'post-2\n' >> "$HOOK_TRACE"
}
`
		aclPath := writeACL(t, src)
		var stdout, stderr bytes.Buffer
		exit := run([]string{"apply", aclPath}, strings.NewReader(""), &stdout, &stderr)
		if exit != 0 {
			t.Fatalf("exit=%d stderr:\n%s", exit, stderr.String())
		}
		got := readFileOrEmpty(t, tracePath)
		want := "nft-check\npre-1\npre-2\nnft-apply\npost-1\npost-2\n"
		if got != want {
			t.Fatalf("执行顺序不符\n--- got ---\n%s--- want ---\n%s", got, want)
		}
		// 执行过 pre-apply 必须重新探测 table：首次探测 + 前置命令后的重探测。
		if calls := readFileOrEmpty(t, os.Getenv("FAKE_NFT_LOG")); strings.Count(calls, "list tables") != 2 {
			t.Fatalf("pre-apply 后应重探测 table，实际 nft 调用:\n%s", calls)
		}
	})

	t.Run("nft -c 失败时不执行 pre-apply", func(t *testing.T) {
		newFakeNft(t)
		t.Setenv("FAKE_NFT_CHECK_EXIT", "1")
		marker := filepath.Join(t.TempDir(), "ran")
		t.Setenv("HOOK_MARKER", marker)

		aclPath := writeACL(t, "ipv6 off\npre-apply { touch \"$HOOK_MARKER\" }\naccept { 1.1.1.1 -> 80 }\ndrop\n")
		var stdout, stderr bytes.Buffer
		exit := run([]string{"apply", aclPath}, strings.NewReader(""), &stdout, &stderr)
		if exit != 2 || !strings.Contains(stderr.String(), "E104") {
			t.Fatalf("exit=%d stderr:\n%s", exit, stderr.String())
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatal("nft -c 失败时不应执行 pre-apply")
		}
	})

	t.Run("pre-apply 失败中止且不应用规则", func(t *testing.T) {
		newFakeNft(t)
		tracePath := filepath.Join(t.TempDir(), "trace.log")
		t.Setenv("HOOK_TRACE", tracePath)

		src := `ipv6 off
pre-apply {
    printf 'pre-1\n' >> "$HOOK_TRACE"
    echo "pre boom" >&2; exit 7
    printf 'pre-3\n' >> "$HOOK_TRACE"
}
accept { 1.1.1.1 -> 80 }
drop
post-apply { printf 'post-1\n' >> "$HOOK_TRACE" }
`
		aclPath := writeACL(t, src)
		var stdout, stderr bytes.Buffer
		exit := run([]string{"apply", aclPath}, strings.NewReader(""), &stdout, &stderr)
		if exit != 2 {
			t.Fatalf("期望 exit 2，实际 %d\nstderr:\n%s", exit, stderr.String())
		}
		errText := stderr.String()
		if !strings.Contains(errText, aclPath+":4:") || !strings.Contains(errText, "E104") ||
			!strings.Contains(errText, "pre-apply") || !strings.Contains(errText, "pre boom") {
			t.Fatalf("错误信息缺少行号或详情:\n%s", errText)
		}
		if got := readFileOrEmpty(t, tracePath); got != "pre-1\n" {
			t.Fatalf("pre-apply 失败后不应继续执行，实际 trace:\n%s", got)
		}
		if _, err := os.Stat(os.Getenv("FAKE_NFT_APPLY_IN")); !os.IsNotExist(err) {
			t.Fatal("pre-apply 失败时不应调用 nft -f 应用规则")
		}
	})

	t.Run("nft -f 失败时不执行 post-apply", func(t *testing.T) {
		newFakeNft(t)
		t.Setenv("FAKE_NFT_APPLY_EXIT", "1")
		marker := filepath.Join(t.TempDir(), "post-ran")
		t.Setenv("HOOK_MARKER", marker)

		aclPath := writeACL(t, "ipv6 off\naccept { 1.1.1.1 -> 80 }\ndrop\npost-apply { touch \"$HOOK_MARKER\" }\n")
		var stdout, stderr bytes.Buffer
		exit := run([]string{"apply", aclPath}, strings.NewReader(""), &stdout, &stderr)
		if exit != 2 || !strings.Contains(stderr.String(), "E104") {
			t.Fatalf("exit=%d stderr:\n%s", exit, stderr.String())
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatal("nft -f 失败时不应执行 post-apply")
		}
	})

	t.Run("post-apply 失败中止后续命令并提示规则已生效", func(t *testing.T) {
		newFakeNft(t)
		tracePath := filepath.Join(t.TempDir(), "trace.log")
		t.Setenv("HOOK_TRACE", tracePath)

		src := `ipv6 off
accept { 1.1.1.1 -> 80 }
drop
post-apply {
    echo "post boom" >&2; exit 3
    printf 'post-2\n' >> "$HOOK_TRACE"
}
`
		aclPath := writeACL(t, src)
		var stdout, stderr bytes.Buffer
		exit := run([]string{"apply", aclPath}, strings.NewReader(""), &stdout, &stderr)
		if exit != 2 {
			t.Fatalf("期望 exit 2，实际 %d\nstderr:\n%s", exit, stderr.String())
		}
		errText := stderr.String()
		if !strings.Contains(errText, aclPath+":5:") || !strings.Contains(errText, "E104") ||
			!strings.Contains(errText, "防火墙规则已生效") || !strings.Contains(errText, "post boom") {
			t.Fatalf("错误信息不符:\n%s", errText)
		}
		if got := readFileOrEmpty(t, tracePath); got != "" {
			t.Fatalf("post-apply 失败后不应执行后续命令:\n%s", got)
		}
	})

	t.Run("|| true 可容忍失败并继续", func(t *testing.T) {
		newFakeNft(t)
		tracePath := filepath.Join(t.TempDir(), "trace.log")
		t.Setenv("HOOK_TRACE", tracePath)

		src := `ipv6 off
pre-apply {
    false || true
    printf 'pre-ok\n' >> "$HOOK_TRACE"
}
accept { 1.1.1.1 -> 80 }
drop
post-apply {
    false || true
    printf 'post-ok\n' >> "$HOOK_TRACE"
}
`
		aclPath := writeACL(t, src)
		var stdout, stderr bytes.Buffer
		exit := run([]string{"apply", aclPath}, strings.NewReader(""), &stdout, &stderr)
		if exit != 0 {
			t.Fatalf("exit=%d stderr:\n%s", exit, stderr.String())
		}
		if got := readFileOrEmpty(t, tracePath); got != "pre-ok\npost-ok\n" {
			t.Fatalf("trace 不符:\n%s", got)
		}
	})

	t.Run("compile 与 -c 不执行钩子", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "should-not-exist")
		t.Setenv("HOOK_MARKER", marker)
		aclPath := writeACL(t, `ipv6 off
pre-apply { touch "$HOOK_MARKER" }
accept { 1.1.1.1 -> 80 }
drop
post-apply { touch "$HOOK_MARKER" }
`)
		for _, args := range [][]string{{"compile", aclPath}, {"-c", aclPath}} {
			var stdout, stderr bytes.Buffer
			if exit := run(args, strings.NewReader(""), &stdout, &stderr); exit != 0 {
				t.Fatalf("%v 失败: exit=%d stderr:\n%s", args, exit, stderr.String())
			}
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatal("compile / -c 不得执行 pre-apply/post-apply")
		}
	})
}

// TestApplyNoHooksFlag --no-hooks 只作用于 apply：跳过 pre-apply / post-apply，规则照常应用。
func TestApplyNoHooksFlag(t *testing.T) {
	newFakeNft(t)
	tracePath := filepath.Join(t.TempDir(), "hooks.log")
	t.Setenv("HOOK_TRACE", tracePath)

	src := `ipv6 off
pre-apply { printf 'pre\n' >> "$HOOK_TRACE" }
accept { 1.1.1.1 -> 80 }
drop
post-apply { printf 'post\n' >> "$HOOK_TRACE" }
`
	aclPath := writeACL(t, src)
	var stdout, stderr bytes.Buffer
	exit := run([]string{"apply", "--no-hooks", aclPath}, strings.NewReader(""), &stdout, &stderr)
	if exit != 0 {
		t.Fatalf("退出码 = %d, stderr:\n%s", exit, stderr.String())
	}
	if got := readFileOrEmpty(t, tracePath); got != "" {
		t.Fatalf("--no-hooks 不应执行任何钩子，实际 trace:\n%s", got)
	}
	if _, err := os.Stat(os.Getenv("FAKE_NFT_APPLY_IN")); err != nil {
		t.Fatalf("--no-hooks 仍应把规则交给 nft -f：%v", err)
	}
}

// TestApplyHookWorkingDir 钩子工作目录固定为调用者家目录，
// 保证 root 下相对路径不随调用方式（cd 到哪、开机 cwd=/）漂移。
func TestApplyHookWorkingDir(t *testing.T) {
	newFakeNft(t)
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	want, err := filepath.EvalSymlinks(homeDir)
	if err != nil {
		t.Fatal(err)
	}
	tracePath := filepath.Join(t.TempDir(), "cwd.log")
	t.Setenv("HOOK_TRACE", tracePath)

	aclPath := writeACL(t, `ipv6 off
accept { 1.1.1.1 -> 80 }
drop
post-apply { pwd -P >> "$HOOK_TRACE" }
`)
	var stdout, stderr bytes.Buffer
	if exit := run([]string{"apply", aclPath}, strings.NewReader(""), &stdout, &stderr); exit != 0 {
		t.Fatalf("退出码 = %d, stderr:\n%s", exit, stderr.String())
	}
	if got := strings.TrimSpace(readFileOrEmpty(t, tracePath)); got != want {
		t.Fatalf("钩子工作目录 = %q, want %q", got, want)
	}
}
