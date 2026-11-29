// Package nftexec 负责把 ruleset 交给系统 nft，并以原子批次替换 table。
package nftexec

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/lixiangzhong/efw/internal/errs"
	"github.com/lixiangzhong/efw/internal/ir"
)

const (
	// nftBinary 是调用的 nft 命令。
	nftBinary = "nft"
	// shellBinary 是执行 pre-apply / post-apply 钩子命令的解释器。
	shellBinary = "/bin/sh"
	// nftPreferredInput 是 ruleset 传给 nft -f 的路径。nft 0.8 不接受 "-"（stdin），
	// 但接受 /dev/stdin；该路径不可用时回退临时文件。
	nftPreferredInput = "/dev/stdin"
)

// Error 是 apply 环境/执行失败（E104），文本已按统一格式渲染。
type Error struct{ line string }

func (e *Error) Error() string { return e.line }

func errorf(format string, args ...any) error {
	return &Error{errs.NewError("", 0, 0, errs.CategoryApply, errs.CodeApply, format, args...).Format()}
}

// ApplyWithHooks 校验并原子替换 table，并在两侧按顺序执行 pre-apply / post-apply 命令：
//
//	nft -c 校验 → pre-apply（逐行）→（若有 pre-apply 则重探测表）→ nft -f 应用 → post-apply（逐行）
//
// 任一阶段失败立即中止（fail-fast）：pre-apply 失败时不应用规则，post-apply 失败时提示规则已生效。
func ApplyWithHooks(ruleset []byte, table, source string, hooks ir.Hooks) error {
	nft, err := exec.LookPath(nftBinary)
	if err != nil {
		return errorf("找不到 %s 命令（应用规则需要 nftables）", nftBinary)
	}
	batch, err := buildBatch(nft, table, ruleset)
	if err != nil {
		return err
	}

	if err := runNftBatch(nft, batch, "-c"); err != nil {
		return errorf("nft 校验失败：%s", err)
	}

	if len(hooks.PreApply) > 0 {
		if err := runHooks(source, "pre-apply", hooks.PreApply, false); err != nil {
			return err
		}
		// pre-apply 可能创建或删除同名 table，应用前必须按当前内核状态重新构造批次。
		batch, err = buildBatch(nft, table, ruleset)
		if err != nil {
			return err
		}
	}

	if err := runNftBatch(nft, batch, ""); err != nil {
		return errorf("nft 应用失败（旧表保持不变）：%s", err)
	}

	if len(hooks.PostApply) > 0 {
		if err := runHooks(source, "post-apply", hooks.PostApply, true); err != nil {
			return err
		}
	}
	return nil
}

func buildBatch(nft, table string, ruleset []byte) ([]byte, error) {
	exists, err := tableExists(nft, table)
	if err != nil {
		return nil, err
	}
	if !exists {
		return ruleset, nil
	}
	return append([]byte("delete table inet "+table+"\n"), ruleset...), nil
}

func runNftBatch(nft string, batch []byte, extraFlag string) error {
	inputPath, cleanup, err := inputPath(batch, nftPreferredInput)
	if err != nil {
		return fmt.Errorf("无法准备 nft 输入：%v", err)
	}
	defer cleanup()

	args := []string{"-f", inputPath}
	if extraFlag != "" {
		args = []string{extraFlag, "-f", inputPath}
	}
	if out, runErr := runNft(nft, args, batch); runErr != nil {
		// 只返回裸文本，E104 前缀由调用方 errorf 统一渲染一次。
		return errors.New(nftOutput(out, runErr))
	}
	return nil
}

func runHooks(source, phase string, cmds []ir.HookCmd, applied bool) error {
	note := ""
	if applied {
		note = "（防火墙规则已生效）"
	}
	for _, cmd := range cmds {
		out, err := runHookCommand(cmd.Command).CombinedOutput()
		if err == nil {
			continue
		}
		detail := nftOutput(string(out), err)
		return &Error{errs.NewError(source, cmd.Line, 0, errs.CategoryApply, errs.CodeApply,
			"%s 命令失败%s：%s：%s", phase, note, cmd.Command, detail).Format()}
	}
	return nil
}

// runHookCommand 构造一条钩子命令；工作目录固定为调用者家目录，避免 root 下
// 继承调用方 cwd 后相对路径（含 `> log`）落到不确定目录。
func runHookCommand(command string) *exec.Cmd {
	cmd := exec.Command(shellBinary, "-c", command)
	cmd.Dir = hookDir()
	return cmd
}

// hookDir 返回钩子的工作目录：调用者家目录（root 下通常 /root），
// 取不到或不是绝对路径时退回 "/"。
func hookDir() string {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "/"
	}
	return home
}

// inputPath 返回把 ruleset 交给 nft -f 的路径。
// nft 0.8 不接受 "-"（stdin），但接受 /dev/stdin；preferred 不可用时退回 0600 临时文件。
func inputPath(ruleset []byte, preferred string) (string, func(), error) {
	if preferred != "" {
		if _, err := os.Stat(preferred); err == nil {
			return preferred, func() {}, nil
		}
	}
	file, err := os.CreateTemp("", "efw-*.nft")
	if err != nil {
		return "", nil, err
	}
	path := file.Name()
	if _, err := file.Write(ruleset); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", nil, err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", nil, err
	}
	return path, func() { _ = os.Remove(path) }, nil
}

// tableExists 通过 nft list tables 判断 table 是否已存在。
// 不依赖缺表错误文案：nft 0.8 是 "Table 'x' does not exist"，nft 1.x 是 "No such file or directory"。
func tableExists(nft, table string) (bool, error) {
	out, err := runNft(nft, []string{"list", "tables"}, nil)
	if err != nil {
		return false, errorf("探测 table inet %s 失败：%s", table, nftOutput(out, err))
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "table" && fields[1] == "inet" && fields[2] == table {
			return true, nil
		}
	}
	return false, nil
}

func runNft(nft string, args []string, stdin []byte) (string, error) {
	cmd := exec.Command(nft, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// nftOutput 汇总 nft 的错误输出，并对权限问题给出提示。
func nftOutput(out string, err error) string {
	text := strings.TrimSpace(out)
	if text == "" {
		if err != nil {
			return err.Error()
		}
		return "未知错误"
	}
	if strings.Contains(text, "Operation not permitted") || strings.Contains(text, "cache initialization failed") {
		return text + "（需要 root 或 CAP_NET_ADMIN）"
	}
	return text
}
