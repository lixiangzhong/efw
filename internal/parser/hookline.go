package parser

import (
	"fmt"
	"strings"
)

// 钩子块的规范块头名（DSL 里大小写不敏感）。
const (
	hookPreApplyName  = "pre-apply"
	hookPostApplyName = "post-apply"
)

// HookLine 是一行 pre-apply / post-apply 块头的词法拆分结果。
type HookLine struct {
	Head    string // 原始块头文本，保留书写的大小写供 format 原样回写
	Inline  bool   // true = 单行块，Content 为块内命令；false = 多行块头
	Content string // 单行块内的命令行，已去首尾空白
	Comment string // 块头同行的尾注释（含 `#`）；无注释时为空
}

// SplitHookLine 把一行识别为 pre-apply / post-apply 的多行块头或单行块。
//
// 必须在 `#` 注释切分之前调用：块内命令允许行内 `#`（如 `sed 's#a#b#'`）与
// `{}`（如 `awk '{print $1}'`）。ok 为 false 表示该行不是钩子块头；ok 为 true
// 且 err 非 nil 表示是钩子块头但格式不合法，由调用方渲染为 E101。
func SplitHookLine(line string) (hook HookLine, ok bool, err error) {
	trimmed := strings.TrimSpace(line)
	open := strings.IndexByte(trimmed, '{')
	if open < 0 {
		return HookLine{}, false, nil
	}
	head := strings.TrimSpace(trimmed[:open])
	label := strings.ToLower(head)
	if label != hookPreApplyName && label != hookPostApplyName {
		return HookLine{}, false, nil
	}

	rest := strings.TrimSpace(trimmed[open+1:])
	if rest == "" || strings.HasPrefix(rest, "#") {
		return HookLine{Head: head, Comment: rest}, true, nil
	}

	// 定界取「其后仅剩空白或 # 注释」的第一个 }。不能取最后一个 }：行尾注释里的
	// } 会被并进命令，静默改变实际执行的命令内容。
	lastClose := -1
	for i := 0; i < len(rest); i++ {
		if rest[i] != '}' {
			continue
		}
		tail := strings.TrimSpace(rest[i+1:])
		if tail != "" && !strings.HasPrefix(tail, "#") {
			lastClose = i
			continue
		}
		return HookLine{
			Head:    head,
			Inline:  true,
			Content: strings.TrimSpace(rest[:i]),
			Comment: tail,
		}, true, nil
	}
	if lastClose >= 0 {
		return HookLine{Head: head}, true, fmt.Errorf("单行 %s 块 } 后只能跟空白或 # 注释", label)
	}
	return HookLine{Head: head}, true, fmt.Errorf("单行 %s 块缺少闭合 }（多行块请将 { 置于行尾）", label)
}
