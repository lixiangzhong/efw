// Package compiler 编排解析、校验、优化与生成四个阶段。
package compiler

import (
	"time"

	"github.com/lixiangzhong/efw/internal/emit"
	"github.com/lixiangzhong/efw/internal/errs"
	"github.com/lixiangzhong/efw/internal/ir"
	"github.com/lixiangzhong/efw/internal/optimize"
	"github.com/lixiangzhong/efw/internal/parser"
	"github.com/lixiangzhong/efw/internal/validate"
)

// Version 是产物头与 --version 使用的版本号。
var Version = "1.9.0"

// Options 是编译与产物头所需的全部参数。
type Options struct {
	Table    string
	Chain    string
	Hook     string
	Priority string
	// PrioritySet 报告 Priority 是否由命令行显式指定；true 时覆盖 ACL 的 priority 指令。
	PrioritySet bool
	LogPrefix   string
	Version     string
	Source      string
	Stamp       bool
	Now         time.Time
}

// Result 是完整编译结果（含产物、告警与 apply 钩子）。
type Result struct {
	Ruleset  []byte
	Warnings []errs.Warning
	Hooks    ir.Hooks
}

// Compile 把 DSL 文本编译为完整 nftables ruleset。
// 成功时返回产物与告警；失败时返回 errs.Errors（含逐条定位）。
func Compile(src []byte, opts Options) ([]byte, []errs.Warning, error) {
	res, err := CompileFull(src, opts)
	if err != nil {
		return nil, nil, err
	}
	return res.Ruleset, res.Warnings, nil
}

// CompileFull 编译 DSL 文本并返回产物、告警与 apply 前后置钩子。
func CompileFull(src []byte, opts Options) (Result, error) {
	file, parseErrs := parser.Parse(opts.Source, src)
	if len(parseErrs) > 0 {
		return Result{}, parseErrs
	}

	problems, warns := validate.Check(file, opts.Source)
	if len(problems) > 0 {
		return Result{}, problems
	}

	unreachable := make(map[int]bool)
	for _, warn := range warns {
		if warn.Code == errs.CodeUnreachableRule {
			unreachable[warn.Line] = true
		}
	}

	plan := optimize.Run(file)
	out := emit.Render(file, plan, emit.Options{
		Table:            opts.Table,
		Chain:            opts.Chain,
		Hook:             opts.Hook,
		Priority:         file.ResolvePriority(opts.Priority, opts.PrioritySet),
		LogPrefix:        opts.LogPrefix,
		Version:          opts.Version,
		Source:           opts.Source,
		Stamp:            opts.Stamp,
		Now:              opts.Now,
		UnreachableLines: unreachable,
	})
	return Result{Ruleset: out, Warnings: warns, Hooks: file.Hooks()}, nil
}
