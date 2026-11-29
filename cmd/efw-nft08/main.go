// efw-nft08 把 ACL DSL 编译为 nft 0.8（CentOS 7）可直接加载的 nftables ruleset，或直接应用。
package main

import (
	"io"
	"os"

	"github.com/lixiangzhong/efw/internal/compiler"
	"github.com/lixiangzhong/efw/internal/efwcli"
	"github.com/lixiangzhong/efw/internal/legacy"
	"github.com/lixiangzhong/efw/internal/nftexec"
)

// version 是 --version 与产物头使用的版本号。
var version = compiler.Version

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run 是 CLI 入口，返回进程退出码：0 成功 / 1 编译错误 / 2 用法错误或 apply 失败。
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return efwcli.Run(efwcli.App{
		Name:     "efw-nft08",
		Usage:    "把 ACL DSL 编译为 nft 0.8（CentOS 7）兼容的 nftables ruleset，或直接应用到内核",
		Version:  version,
		Compiler: compile,
		Applier:  nftexec.ApplyWithHooks,
	}, args, stdin, stdout, stderr)
}

// compile 使用 nft 0.8 方言编译：数字 priority、拆分 th dport、禁用 masquerade。
func compile(src []byte, opts efwcli.Options) (efwcli.CompileResult, error) {
	res, err := legacy.CompileFull(src, legacy.Options{
		Table:       opts.Table,
		Chain:       opts.Chain,
		Hook:        opts.Hook,
		Priority:    opts.Priority,
		PrioritySet: opts.PrioritySet,
		LogPrefix:   opts.LogPrefix,
		Version:     opts.Version,
		Source:      opts.Source,
		Stamp:       opts.Stamp,
		Now:         opts.Now,
	})
	if err != nil {
		return efwcli.CompileResult{}, err
	}
	// Result 与 CompileResult 字段一致：直接转换，新增字段时靠编译期报错而非静默丢失。
	return efwcli.CompileResult(res), nil
}
