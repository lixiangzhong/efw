// Package parser 把 DSL 文本解析为 ir.File。
//
// 解析器负责：文件头指令、动作块（accept/allow/drop/reject { ... }）、匹配规则、
// 单独动作行（等价 action { * }）、地址/端口取值规范化，以及所有可在单行/单块内判定的语法与取值错误。
// 跨规则、跨指令的语义检查由 validate 包负责。
package parser

import (
	"bytes"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/lixiangzhong/efw/internal/errs"
	"github.com/lixiangzhong/efw/internal/ir"
)

// utf8BOM 是可能出现在文件头部的字节序标记。
const utf8BOM = "\xef\xbb\xbf"

// verdictWordList 是提示文案里列出的合法动作词；allow 是 accept 的别名。
const verdictWordList = "accept|allow|drop|reject"

// portItemRe 匹配单个端口项（80 或 80-90）。
var portItemRe = regexp.MustCompile(`^[0-9]+(-[0-9]+)?$`)

// ifaceNameRe 校验真实网卡名：Linux 网卡名上限 15 字节，允许字母/数字/_.@-。
var ifaceNameRe = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,15}$`)

// ifacePatternRe 是 iface 规则可用的网卡名/通配符：允许尾缀 *（nft iifname 通配符），
// 例如 "br-*"、"docker*"；masquerade 的出接口仍用 ifaceNameRe 严格校验。
var ifacePatternRe = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,14}\*?$`)

// setNameRe 校验命名集合名与引用：字母/下划线开头，后接字母/数字/下划线，长度 1-32。
var setNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,31}$`)

// directiveNames 是文件头指令名。
var directiveNames = map[string]struct{}{
	"established": {},
	"ipv6":        {},
	"forward":     {},
	"priority":    {},
}

// blockKind 区分动作块、masquerade（出站源 NAT）、dnat（入站目的 NAT）块、命名集合块与 apply 钩子块。
type blockKind uint8

const (
	blockVerdict blockKind = iota
	blockMasquerade
	blockDnat
	blockSet
	blockPreApply
	blockPostApply
)

func (k blockKind) isHook() bool {
	return k == blockPreApply || k == blockPostApply
}

// hookLabel 返回钩子块的规范块头名；非钩子块返回空串。
func (k blockKind) hookLabel() string {
	switch k {
	case blockPreApply:
		return hookPreApplyName
	case blockPostApply:
		return hookPostApplyName
	}
	return ""
}

// blockCtx 是当前块的上下文：动作块带 verdict，masquerade 块收集 NAT 规则，
// 命名集合块收集地址元素（setIndex 指向 ir.File.Sets 中的条目）。
type blockCtx struct {
	kind     blockKind
	verdict  ir.Verdict
	line     int
	rules    int
	elements int
	setIndex int
}

// Parse 解析 DSL 文本。返回错误非空时文件不可编译。
func Parse(fileName string, src []byte) (*ir.File, errs.Errors) {
	p := &parser{fileName: fileName}
	p.run(src)
	if len(p.errs) > 0 {
		return nil, p.errs
	}
	return p.file, nil
}

type parser struct {
	fileName string
	file     *ir.File
	errs     errs.Errors

	estSet       bool
	ipv6Set      bool
	forwardSet   bool
	prioritySet  bool
	rulesStarted bool
	block        *blockCtx
}

func (p *parser) run(src []byte) {
	p.file = &ir.File{Established: true, IPv6: true, Forward: true}

	body := bytes.TrimPrefix(src, []byte(utf8BOM))
	for i, rawLine := range strings.Split(string(body), "\n") {
		p.parseLine(i+1, rawLine)
	}

	if p.block != nil {
		p.syntaxErr(p.block.line, "块未闭合（缺少 }）")
	}
}

func (p *parser) parseLine(lineNo int, rawLine string) {
	line := strings.TrimSuffix(rawLine, "\r")
	// pre-apply / post-apply 块内保留原始 shell 命令（允许行内 # 与 {}），仅识别整行 # 注释与独占 }。
	if p.block != nil && p.block.kind.isHook() {
		p.parseHookLine(lineNo, line)
		return
	}
	if hook, ok, err := SplitHookLine(line); ok {
		if err != nil {
			p.syntaxErr(lineNo, "%s", err)
			return
		}
		if hook.Inline {
			p.parseInlineHook(lineNo, hookKind(hook.Head), hook.Content)
		} else {
			p.openHookBlock(lineNo, hookKind(hook.Head))
		}
		return
	}
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		line = line[:idx]
	}
	text := strings.TrimSpace(line)
	if text == "" {
		return
	}

	if text == "}" {
		p.closeBlock(lineNo)
		return
	}
	// masquerade 是独立块：可单行 `masquerade { eth1 }`，也可分行。
	if content, ok := inlineMasquerade(text); ok {
		p.parseInlineMasquerade(lineNo, rawLine, content)
		return
	}
	if isMasqueradeHeader(text) {
		p.openMasqueradeBlock(lineNo)
		return
	}
	// dnat 是独立块：可单行 `dnat { ... }`，也可分行。
	if content, ok := inlineDnat(text); ok {
		p.parseInlineDnat(lineNo, rawLine, content)
		return
	}
	if isDnatHeader(text) {
		p.openDnatBlock(lineNo)
		return
	}
	if verdict, content, ok := inlineBlock(text); ok {
		p.parseInlineBlock(lineNo, rawLine, verdict, content)
		return
	}
	if verdict, ok := blockHeaderVerdict(text); ok {
		p.openBlock(lineNo, verdict)
		return
	}
	// 命名集合定义块头是裸名字；误写成 `@ABC {` 时给明确提示（@ 只用于引用）。
	if name, ok := atSetDefinition(text); ok {
		p.syntaxErr(lineNo, "命名集合定义块头不写 @（写成 `%s {`）；@ 只用于规则里的引用", name)
		return
	}
	// 命名集合块：块头是裸名字（`ABC {`），也可能写成单行（`ABC { 1.1.1.1 }`）。
	if name, content, ok := p.inlineNamedSet(text); ok {
		p.parseInlineNamedSet(lineNo, name, content)
		return
	}
	if name, ok := p.namedSetHeader(text); ok {
		p.openNamedSetBlock(lineNo, name)
		return
	}
	if isSetKeywordLine(text) {
		p.syntaxErr(lineNo, "命名集合块头直接写名字（如 `ABC {`），不需要 set 关键字")
		return
	}
	if strings.HasSuffix(text, "{") {
		p.syntaxErr(lineNo, "块头格式错误（应为 "+verdictWordList+" {、masquerade {、dnat { 或命名集合 `NAME {`）或花括号未闭合")
		return
	}
	if p.block != nil {
		switch p.block.kind {
		case blockMasquerade:
			p.parseMasqueradeEntry(lineNo, rawLine, text)
		case blockDnat:
			p.parseDnatEntry(lineNo, rawLine, text)
		case blockSet:
			p.parseSetElements(lineNo, text)
		default:
			p.parseBlockRule(lineNo, rawLine, text)
		}
		return
	}
	p.parseTopLine(lineNo, rawLine, text)
}

// inlineBlock 识别单行块：`accept { <一条规则> }`。
func inlineBlock(text string) (ir.Verdict, string, bool) {
	idx := strings.IndexByte(text, '{')
	if idx < 0 || !strings.HasSuffix(text, "}") {
		return 0, "", false
	}
	verdict, ok := parseVerdict(strings.TrimSpace(text[:idx]))
	if !ok {
		return 0, "", false
	}
	return verdict, strings.TrimSpace(text[idx+1 : len(text)-1]), true
}

// inlineMasquerade 识别单行 masquerade 块：`masquerade { <条目> }`。
func inlineMasquerade(text string) (string, bool) {
	if !strings.HasSuffix(text, "}") {
		return "", false
	}
	idx := strings.IndexByte(text, '{')
	if idx < 0 {
		return "", false
	}
	if !strings.EqualFold(strings.TrimSpace(text[:idx]), "masquerade") {
		return "", false
	}
	return strings.TrimSpace(text[idx+1 : len(text)-1]), true
}

// isMasqueradeHeader 识别块头 `masquerade {`（关键字大小写不敏感）。
func isMasqueradeHeader(text string) bool {
	if !strings.HasSuffix(text, "{") {
		return false
	}
	name := strings.TrimSpace(strings.TrimSuffix(text, "{"))
	return strings.EqualFold(name, "masquerade")
}

// parseInlineBlock 解析单行块；内容按块内一条规则处理。
func (p *parser) parseInlineBlock(lineNo int, rawLine string, verdict ir.Verdict, content string) {
	if p.block != nil {
		p.syntaxErr(lineNo, "不支持嵌套块")
		return
	}
	if content == "" {
		p.syntaxErr(lineNo, "块内至少需要一条规则")
		return
	}
	if strings.Count(content, "{") != strings.Count(content, "}") {
		p.syntaxErr(lineNo, "端口列表的花括号不匹配")
		return
	}
	p.rulesStarted = true
	p.block = &blockCtx{verdict: verdict, line: lineNo}
	p.parseBlockRule(lineNo, rawLine, content)
	p.block = nil
}

// parseInlineMasquerade 解析单行 masquerade 块；内容按一条 NAT 规则处理。
func (p *parser) parseInlineMasquerade(lineNo int, rawLine, content string) {
	if p.block != nil {
		p.syntaxErr(lineNo, "masquerade 不能嵌套在其他块内")
		return
	}
	if content == "" {
		p.syntaxErr(lineNo, "masquerade 块内至少需要一条规则")
		return
	}
	p.rulesStarted = true
	p.block = &blockCtx{kind: blockMasquerade, line: lineNo}
	p.parseMasqueradeEntry(lineNo, rawLine, content)
	p.block = nil
}

// openMasqueradeBlock 打开分行 masquerade 块。
func (p *parser) openMasqueradeBlock(lineNo int) {
	if p.block != nil {
		p.syntaxErr(lineNo, "masquerade 不能嵌套在其他块内")
		return
	}
	p.rulesStarted = true
	p.block = &blockCtx{kind: blockMasquerade, line: lineNo}
}

// inlineDnat 识别单行 dnat 块：`dnat { <条目> }`。
func inlineDnat(text string) (string, bool) {
	if !strings.HasSuffix(text, "}") {
		return "", false
	}
	idx := strings.IndexByte(text, '{')
	if idx < 0 {
		return "", false
	}
	if !strings.EqualFold(strings.TrimSpace(text[:idx]), "dnat") {
		return "", false
	}
	return strings.TrimSpace(text[idx+1 : len(text)-1]), true
}

// isDnatHeader 识别块头 `dnat {`（关键字大小写不敏感）。
func isDnatHeader(text string) bool {
	if !strings.HasSuffix(text, "{") {
		return false
	}
	name := strings.TrimSpace(strings.TrimSuffix(text, "{"))
	return strings.EqualFold(name, "dnat")
}

// parseInlineDnat 解析单行 dnat 块；内容按一条 NAT 规则处理。
func (p *parser) parseInlineDnat(lineNo int, rawLine, content string) {
	if p.block != nil {
		p.syntaxErr(lineNo, "dnat 不能嵌套在其他块内")
		return
	}
	if content == "" {
		p.syntaxErr(lineNo, "dnat 块内至少需要一条规则")
		return
	}
	p.rulesStarted = true
	p.block = &blockCtx{kind: blockDnat, line: lineNo}
	p.parseDnatEntry(lineNo, rawLine, content)
	p.block = nil
}

// openDnatBlock 打开分行 dnat 块。
func (p *parser) openDnatBlock(lineNo int) {
	if p.block != nil {
		p.syntaxErr(lineNo, "dnat 不能嵌套在其他块内")
		return
	}
	p.rulesStarted = true
	p.block = &blockCtx{kind: blockDnat, line: lineNo}
}

// blockHeaderVerdict 判断一行是否是块头（accept/allow/drop/reject {），返回块动作。
func blockHeaderVerdict(text string) (ir.Verdict, bool) {
	if !strings.HasSuffix(text, "{") {
		return 0, false
	}
	name := strings.TrimSpace(strings.TrimSuffix(text, "{"))
	fields := strings.Fields(name)
	if len(fields) != 1 {
		return 0, false
	}
	return parseVerdict(fields[0])
}

func (p *parser) openBlock(lineNo int, verdict ir.Verdict) {
	if p.block != nil {
		p.syntaxErr(lineNo, "不支持嵌套块")
		return
	}
	p.rulesStarted = true
	p.block = &blockCtx{verdict: verdict, line: lineNo}
}

// namedSetHeader 识别命名集合块头 `NAME {`（裸名字，不带 set 关键字）。
func (p *parser) namedSetHeader(text string) (string, bool) {
	if !strings.HasSuffix(text, "{") {
		return "", false
	}
	name := strings.TrimSpace(strings.TrimSuffix(text, "{"))
	if !setNameRe.MatchString(name) {
		return "", false
	}
	return name, true
}

// inlineNamedSet 识别单行命名集合块 `NAME { 1.1.1.1 2.2.2.2 }`。
func (p *parser) inlineNamedSet(text string) (string, string, bool) {
	if !strings.HasSuffix(text, "}") {
		return "", "", false
	}
	idx := strings.IndexByte(text, '{')
	if idx < 0 {
		return "", "", false
	}
	name := strings.TrimSpace(text[:idx])
	if !setNameRe.MatchString(name) {
		return "", "", false
	}
	return name, strings.TrimSpace(text[idx+1 : len(text)-1]), true
}

// openNamedSetBlock 打开分行命名集合块。
func (p *parser) openNamedSetBlock(lineNo int, name string) {
	if p.block != nil {
		p.syntaxErr(lineNo, "命名集合块必须定义在动作块之外（不能嵌套）")
		return
	}
	if strings.EqualFold(name, "set") {
		p.syntaxErr(lineNo, "命名集合块头直接写名字（如 `ABC {`），不需要 set 关键字")
		return
	}
	p.file.Sets = append(p.file.Sets, ir.NamedSet{Line: lineNo, Name: name})
	p.block = &blockCtx{kind: blockSet, line: lineNo, setIndex: len(p.file.Sets) - 1}
}

// parseInlineNamedSet 解析单行命名集合块。
func (p *parser) parseInlineNamedSet(lineNo int, name, content string) {
	if content == "" {
		p.syntaxErr(lineNo, "命名集合 %s 至少需要一个地址", name)
		return
	}
	p.openNamedSetBlock(lineNo, name)
	if p.block == nil {
		return
	}
	p.parseSetElements(lineNo, content)
	p.closeBlock(lineNo)
}

// parseSetElements 解析命名集合块内的地址元素；一行可写多个，逗号与空白都作分隔。
func (p *parser) parseSetElements(lineNo int, text string) {
	set := &p.file.Sets[p.block.setIndex]
	fields := strings.FieldsFunc(text, func(r rune) bool {
		return r == ',' || unicode.IsSpace(r)
	})
	for _, raw := range fields {
		addr, msg := parseAddr(raw)
		if msg != "" || addr.Any {
			p.semanticErr(lineNo, "集合元素必须是 IPv4/IPv6 地址或 CIDR，得到 %q", raw)
			continue
		}
		set.Elements = append(set.Elements, addr.Value)
		p.block.elements++
	}
}

func (p *parser) closeBlock(lineNo int) {
	if p.block == nil {
		p.syntaxErr(lineNo, "多余的 }（没有打开的块）")
		return
	}
	if p.block.kind == blockSet {
		if p.block.elements == 0 {
			p.syntaxErr(p.block.line, "命名集合 %s 至少需要一个地址", p.file.Sets[p.block.setIndex].Name)
		}
		p.block = nil
		return
	}
	if p.block.rules == 0 {
		switch p.block.kind {
		case blockMasquerade:
			p.syntaxErr(p.block.line, "masquerade 块内至少需要一条规则")
		case blockDnat:
			p.syntaxErr(p.block.line, "dnat 块内至少需要一条规则")
		case blockPreApply, blockPostApply:
			p.syntaxErr(p.block.line, "%s 块内至少需要一条命令", p.block.kind.hookLabel())
		default:
			p.syntaxErr(p.block.line, "块内至少需要一条规则")
		}
	}
	p.block = nil
}

// hookKind 把已通过 SplitHookLine 校验的块头映射为块种类。
func hookKind(head string) blockKind {
	if strings.EqualFold(head, hookPostApplyName) {
		return blockPostApply
	}
	return blockPreApply
}

func (p *parser) openHookBlock(lineNo int, kind blockKind) {
	if p.block != nil {
		p.syntaxErr(lineNo, "%s 不能嵌套在其他块内", kind.hookLabel())
		return
	}
	p.rulesStarted = true
	p.block = &blockCtx{kind: kind, line: lineNo}
}

func (p *parser) parseInlineHook(lineNo int, kind blockKind, content string) {
	if p.block != nil {
		p.syntaxErr(lineNo, "%s 不能嵌套在其他块内", kind.hookLabel())
		return
	}
	if content == "" {
		p.syntaxErr(lineNo, "%s 块内至少需要一条命令", kind.hookLabel())
		return
	}
	p.rulesStarted = true
	p.appendHookCmd(kind, lineNo, content)
}

func (p *parser) parseHookLine(lineNo int, line string) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return
	}
	if trimmed == "}" {
		p.closeBlock(lineNo)
		return
	}
	p.appendHookCmd(p.block.kind, lineNo, trimmed)
	p.block.rules++
}

func (p *parser) appendHookCmd(kind blockKind, lineNo int, cmd string) {
	entry := ir.HookCmd{Line: lineNo, Command: cmd}
	if kind == blockPostApply {
		p.file.PostApply = append(p.file.PostApply, entry)
		return
	}
	p.file.PreApply = append(p.file.PreApply, entry)
}

func (p *parser) parseTopLine(lineNo int, rawLine, text string) {
	fields := strings.Fields(text)
	first := strings.ToLower(fields[0])
	// 块外只允许文件头指令与空行/注释；规则和动作行都必须写在动作块内。
	switch {
	case first == "default":
		p.directiveErr(lineNo, "default 指令已移除：未命中策略改由文件末尾的兜底规则表达（如 drop { * }）")
	case first == "output":
		p.directiveErr(lineNo, "output 指令已移除：产物快照改用 compile -o 或重定向（如 efw compile -f fw.sh -o /etc/nftables.d/efw.nft）")
	case first == "v6-bootstrap":
		p.directiveErr(lineNo, "v6-bootstrap 指令已移除：请改用 ipv6 auto|off（ipv6 off 会拦截所有外部入站 IPv6 流量）")
	case isDirective(first):
		p.parseDirective(lineNo, fields)
	case looksLikeUnknownDirective(fields):
		p.directiveErr(lineNo, "未知指令 %q", fields[0])
	case isVerdictWord(first):
		p.parseStandaloneAction(lineNo, rawLine, fields)
	case first == "log":
		if len(fields) == 1 {
			p.syntaxErr(lineNo, "单独 log 已移除：请写成 log drop / log accept，或放进动作块")
			return
		}
		if isVerdictWord(fields[1]) {
			if len(fields) != 2 {
				p.syntaxErr(lineNo, "兜底简写只接受 [log] "+verdictWordList)
				return
			}
			p.parseStandaloneAction(lineNo, rawLine, fields)
			return
		}
		p.syntaxErr(lineNo, "单独 log 已移除：请写成 log drop / log accept，或放进动作块")
	case first == "iface":
		p.syntaxErr(lineNo, "iface 规则必须写在动作块内（如 accept { iface eth0 }）")
	case first == "masquerade":
		p.syntaxErr(lineNo, "masquerade 是独立块，块头写成 `masquerade {`（单行可写 `masquerade { eth1 }`）")
	case first == "dnat":
		p.syntaxErr(lineNo, "dnat 是独立块，块头写成 `dnat {`（单行可写 `dnat { ... to 443 }`）")
	case first == hookPreApplyName || first == hookPostApplyName:
		p.syntaxErr(lineNo, "%s 是独立块，块头写成 `%s {`（单行可写 `%s { <命令> }`）", first, first, first)
	default:
		p.syntaxErr(lineNo, "规则必须写在动作块内（如 accept { ... } / drop { ... } / reject { ... }；allow 是 accept 的别名）")
	}
}

// parseStandaloneAction 解析块外兜底简写：[log] accept|allow|drop|reject，
// 等价于 verdict { * }（匹配一切，只能是展开后的最后一条）。
func (p *parser) parseStandaloneAction(lineNo int, rawLine string, fields []string) {
	p.rulesStarted = true
	log := false
	idx := 0
	if strings.EqualFold(fields[0], "log") {
		log = true
		idx = 1
	}
	if len(fields) != idx+1 {
		p.syntaxErr(lineNo, "兜底简写只接受 [log] "+verdictWordList)
		return
	}
	verdict, ok := parseVerdict(fields[idx])
	if !ok {
		p.syntaxErr(lineNo, "%q 不是合法动作（"+verdictWordList+"）", fields[idx])
		return
	}
	p.appendRule(lineNo, rawLine, "", ir.Addr{Any: true}, ir.Addr{Any: true}, ir.ProtoAny, ir.PortSet{}, log, false, verdict)
}

func (p *parser) parseDirective(lineNo int, fields []string) {
	name := strings.ToLower(fields[0])
	if p.rulesStarted {
		p.directiveErr(lineNo, "指令 %s 必须位于所有规则之前", name)
		return
	}
	if len(fields) != 2 {
		p.syntaxErr(lineNo, "指令 %s 需要一个参数", name)
		return
	}
	value := strings.ToLower(fields[1])

	switch name {
	case "established":
		if p.estSet {
			p.directiveErr(lineNo, "established 指令重复")
			return
		}
		v, ok := parseAutoOff(value)
		if !ok {
			p.semanticErr(lineNo, "established 只接受 auto 或 off，得到 %q", fields[1])
			return
		}
		p.file.Established = v
		p.estSet = true
	case "ipv6":
		if p.ipv6Set {
			p.directiveErr(lineNo, "ipv6 指令重复")
			return
		}
		v, ok := parseAutoOff(value)
		if !ok {
			p.semanticErr(lineNo, "ipv6 只接受 auto 或 off，得到 %q", fields[1])
			return
		}
		p.file.IPv6 = v
		p.ipv6Set = true
	case "forward":
		if p.forwardSet {
			p.directiveErr(lineNo, "forward 指令重复")
			return
		}
		v, ok := parseAutoOff(value)
		if !ok {
			p.semanticErr(lineNo, "forward 只接受 auto 或 off，得到 %q", fields[1])
			return
		}
		p.file.Forward = v
		p.forwardSet = true
	case "priority":
		if p.prioritySet {
			p.directiveErr(lineNo, "priority 指令重复")
			return
		}
		v, ok := ir.NormalizePriority(fields[1])
		if !ok {
			p.semanticErr(lineNo, "priority 只接受 nft 关键字（raw|mangle|filter|security|dstnat|srcnat）或 32 位整数，得到 %q", fields[1])
			return
		}
		p.file.Priority = v
		p.prioritySet = true
	}
}

// ruleParts 是一条规则解析完成的中间结果。
type ruleParts struct {
	src     ir.Addr
	dst     ir.Addr
	proto   ir.Proto
	ports   ir.PortSet
	log     bool
	logOnly bool
	verdict ir.Verdict
}

// parseRuleWithArrow 解析动作块内带 -> 的规则主体：动作可省略并继承 blockVerdict，
// 显式动作必须与 blockVerdict 一致；协议 token 可出现在匹配部分的任意位置且最多一次。
func (p *parser) parseRuleWithArrow(lineNo int, text string, blockVerdict ir.Verdict) (ruleParts, bool) {
	var parts ruleParts

	arrow := strings.Index(text, "->")
	if arrow < 0 {
		p.syntaxErr(lineNo, "规则缺少 ->")
		return parts, false
	}
	if strings.Contains(text[arrow+2:], "->") {
		p.syntaxErr(lineNo, "规则中出现多个 ->")
		return parts, false
	}
	lhsText := strings.TrimSpace(text[:arrow])
	rhsText := strings.TrimSpace(text[arrow+2:])
	if lhsText == "" || rhsText == "" {
		p.syntaxErr(lineNo, "-> 两侧都不能为空")
		return parts, false
	}
	if strings.Count(rhsText, "{") != strings.Count(rhsText, "}") {
		p.syntaxErr(lineNo, "端口列表的花括号不匹配")
		return parts, false
	}

	fields := splitRuleFields(rhsText)
	if len(fields) == 0 {
		p.syntaxErr(lineNo, "规则缺少动作与匹配部分")
		return parts, false
	}

	var matchTokens []string
	log := false
	n := len(fields)
	if n > 0 {
		last := strings.ToLower(fields[n-1])
		if last == "log" {
			log = true
			n--
		} else if v, ok := parseVerdict(fields[n-1]); ok {
			if v != blockVerdict {
				p.semanticErr(lineNo, "块内规则动作必须与块头一致（块为 %s）", blockVerdict)
				return parts, false
			}
			n--
			if n > 0 && strings.EqualFold(fields[n-1], "log") {
				log = true
				n--
			}
		}
	}
	parts.verdict, parts.log = blockVerdict, log
	matchTokens = fields[:n]
	if len(matchTokens) == 0 {
		p.syntaxErr(lineNo, "规则缺少匹配部分")
		return parts, false
	}
	matchTokens = mergePortListFragments(matchTokens)

	lhsTokens := splitRuleFields(lhsText)
	if len(lhsTokens) == 0 {
		p.syntaxErr(lineNo, "缺少源地址")
		return parts, false
	}
	if hasIfaceToken(lhsTokens) || hasIfaceToken(matchTokens) {
		p.syntaxErr(lineNo, "iface 只能单独写成规则（如 `accept { iface eth0 }`），不能与其他匹配条件组合")
		return parts, false
	}

	proto, lhsTokens, protoFound, ok := p.extractProtoTokens(lineNo, lhsTokens, ir.ProtoAny, false)
	if !ok {
		return parts, false
	}
	proto, matchTokens, _, ok = p.extractProtoTokens(lineNo, matchTokens, proto, protoFound)
	if !ok {
		return parts, false
	}
	parts.proto = proto

	if len(lhsTokens) == 0 {
		p.syntaxErr(lineNo, "缺少源地址（隐式 * 源请写 *）")
		return parts, false
	}
	if len(lhsTokens) != 1 {
		p.syntaxErr(lineNo, "源地址只能有一个 token（协议 / iface 请单独写）")
		return parts, false
	}
	src, ok := p.parseSrcToken(lineNo, lhsTokens[0])
	if !ok {
		return parts, false
	}
	parts.src = src

	dst, ports, ok := p.parseRhsMatchTokens(lineNo, matchTokens)
	if !ok {
		return parts, false
	}
	parts.dst, parts.ports = dst, ports
	return parts, true
}

// parseBlockRule 解析动作块内的规则：action 可省略（继承块动作），显式动作必须与块一致。
func (p *parser) parseBlockRule(lineNo int, rawLine, text string) {
	verdict := p.block.verdict
	fields := strings.Fields(text)
	first := strings.ToLower(fields[0])
	if isDirective(first) || first == "default" || first == "output" || first == "v6-bootstrap" {
		p.directiveErr(lineNo, "指令不能出现在块内")
		return
	}
	if isVerdictWord(first) || first == "log" {
		p.semanticErr(lineNo, "动作行不能出现在块内（块内规则只写匹配条件；兜底写 `*`）")
		return
	}
	if first == "masquerade" {
		p.syntaxErr(lineNo, "masquerade 是独立块，不能写在动作块内")
		return
	}
	if first == hookPreApplyName || first == hookPostApplyName {
		p.syntaxErr(lineNo, "%s 是独立块，不能写在动作块内", first)
		return
	}
	if first == "dnat" {
		p.syntaxErr(lineNo, "dnat 是独立块，不能写在动作块内")
		return
	}
	if first == ir.PrivateName {
		p.parsePrivateRule(lineNo, rawLine, text, verdict)
		return
	}
	if first == "iface" {
		p.parseIfaceRule(lineNo, rawLine, text, verdict)
		return
	}
	if name, ok := p.namedSetHeader(text); ok {
		p.syntaxErr(lineNo, "命名集合 %q 必须定义在动作块之外", name)
		return
	}

	arrow := strings.Index(text, "->")
	if arrow < 0 {
		p.parseBlockShortRule(lineNo, rawLine, text, verdict)
		return
	}
	parts, ok := p.parseRuleWithArrow(lineNo, text, verdict)
	if !ok {
		return
	}
	if !p.checkFamilies(lineNo, parts.src, parts.dst) {
		return
	}
	p.appendRule(lineNo, rawLine, "", parts.src, parts.dst, parts.proto, parts.ports, parts.log, parts.logOnly, parts.verdict)
	p.block.rules++
}

// parsePrivateRule 解析独立规则 `private [log]`：匹配私有源地址（RFC1918 + RFC4193 ULA）上的全部流量。
// private 只能单独成行，不支持与目的地址/协议/端口组合。
func (p *parser) parsePrivateRule(lineNo int, rawLine, text string, verdict ir.Verdict) {
	fields := splitRuleFields(text)
	rest := fields[1:]
	log := false
	if n := len(rest); n > 0 {
		if strings.EqualFold(rest[n-1], "log") {
			log = true
			rest = rest[:n-1]
		} else if v, ok := parseVerdict(rest[n-1]); ok {
			if v != verdict {
				p.semanticErr(lineNo, "块内规则动作必须与块头一致（块为 %s）", verdict)
				return
			}
			rest = rest[:n-1]
			if len(rest) > 0 && strings.EqualFold(rest[len(rest)-1], "log") {
				log = true
				rest = rest[:len(rest)-1]
			}
		}
	}
	if len(rest) > 0 {
		p.syntaxErr(lineNo, "private 只能单独成行（表示私有源地址）")
		return
	}
	src := ir.Addr{Family: ir.FamilyAny, Named: ir.PrivateName}
	p.appendRule(lineNo, rawLine, "", src, ir.Addr{Any: true}, ir.ProtoAny, ir.PortSet{}, log, false, verdict)
	p.block.rules++
}

// parseIfaceRule 解析独立规则 `iface <网卡名> [log]`：匹配该入口网卡上的全部流量。
// iface 不支持与其他匹配条件组合（简化为「整块网卡」语义）。
func (p *parser) parseIfaceRule(lineNo int, rawLine, text string, verdict ir.Verdict) {
	fields := splitRuleFields(text)
	if len(fields) < 2 {
		p.syntaxErr(lineNo, "iface 后面缺少网卡名")
		return
	}
	name := fields[1]
	if !ifacePatternRe.MatchString(name) {
		p.semanticErr(lineNo, "网卡名 %q 不合法（允许字母/数字/_.@-，可带尾缀 *，长度 1-15）", name)
		return
	}

	rest := fields[2:]
	log := false
	if n := len(rest); n > 0 {
		if strings.EqualFold(rest[n-1], "log") {
			log = true
			rest = rest[:n-1]
		} else if v, ok := parseVerdict(rest[n-1]); ok {
			if v != verdict {
				p.semanticErr(lineNo, "块内规则动作必须与块头一致（块为 %s）", verdict)
				return
			}
			rest = rest[:n-1]
			if len(rest) > 0 && strings.EqualFold(rest[len(rest)-1], "log") {
				log = true
				rest = rest[:len(rest)-1]
			}
		}
	}
	if len(rest) > 0 {
		p.syntaxErr(lineNo, "iface 规则只支持 `iface <网卡名> [log]`，不能与其他匹配条件组合")
		return
	}
	p.appendRule(lineNo, rawLine, name, ir.Addr{Any: true}, ir.Addr{Any: true}, ir.ProtoAny, ir.PortSet{}, log, false, verdict)
	p.block.rules++
}

// parseMasqueradeEntry 解析 masquerade 块内的一行，并追加到 File.Masquerades。
func (p *parser) parseMasqueradeEntry(lineNo int, rawLine, text string) {
	if strings.HasSuffix(text, "{") {
		p.syntaxErr(lineNo, "masquerade 块内不支持嵌套块")
		return
	}
	entry, ok := p.parseMasquerade(lineNo, rawLine, text)
	if !ok {
		return
	}
	p.file.Masquerades = append(p.file.Masquerades, entry)
	p.block.rules++
}

// parseMasquerade 解析一条出站 NAT 规则，支持两种形式：
//
//	<出接口>                → oifname "<iface>" masquerade
//	<源地址> -> <出接口>     → [ip|ip6] saddr <src> oifname "<iface>" masquerade
//
// 源地址额外支持 private（展开 IPv4/IPv6 两条，复用 private4/private6 集合）。
func (p *parser) parseMasquerade(lineNo int, rawLine, text string) (ir.Masquerade, bool) {
	entry := ir.Masquerade{Line: lineNo, Raw: rawLine}

	arrow := strings.Index(text, "->")
	if arrow < 0 {
		token := strings.TrimSpace(text)
		if token == "" || len(strings.Fields(token)) != 1 {
			p.syntaxErr(lineNo, "masquerade 每行只能写一条规则（出接口，或 `源地址 -> 出接口`）")
			return entry, false
		}
		if strings.EqualFold(token, ir.PrivateName) {
			p.semanticErr(lineNo, "private 需要写成 `private -> <出接口>`")
			return entry, false
		}
		if _, msg := parseAddr(token); msg == "" {
			p.semanticErr(lineNo, "源地址需要写成 `<源地址> -> <出接口>`")
			return entry, false
		}
		// 裸 token 只能是出接口名；纯数字/点号更像写错的地址（如 300.1.1.1），
		// 不允许被静默当成接口名（确实需要时写成 `* -> <接口名>`）。
		if !hasASCIILetter(token) {
			p.semanticErr(lineNo, "源地址需要写成 `<源地址> -> <出接口>`")
			return entry, false
		}
		if !p.checkMasqueradeIface(lineNo, token) {
			return entry, false
		}
		entry.Src = ir.Addr{Any: true}
		entry.Iface = token
		return entry, true
	}

	if strings.Contains(text[arrow+2:], "->") {
		p.syntaxErr(lineNo, "masquerade 规则中出现多个 ->")
		return entry, false
	}
	lhs := strings.TrimSpace(text[:arrow])
	rhs := strings.TrimSpace(text[arrow+2:])
	if lhs == "" || rhs == "" {
		p.syntaxErr(lineNo, "-> 两侧都不能为空")
		return entry, false
	}
	if len(strings.Fields(lhs)) != 1 {
		p.semanticErr(lineNo, "masquerade 源地址只能有一个 token")
		return entry, false
	}
	if len(strings.Fields(rhs)) != 1 {
		p.semanticErr(lineNo, "masquerade 出接口只能有一个")
		return entry, false
	}
	src, ok := p.parseMasqueradeSrc(lineNo, lhs)
	if !ok {
		return entry, false
	}
	if !p.checkMasqueradeIface(lineNo, rhs) {
		return entry, false
	}
	entry.Src, entry.Iface = src, rhs
	return entry, true
}

// parseMasqueradeSrc 解析 -> 左侧的源地址；private 作为命名集合保留。
func (p *parser) parseMasqueradeSrc(lineNo int, raw string) (ir.Addr, bool) {
	if strings.EqualFold(raw, ir.PrivateName) {
		return ir.Addr{Named: ir.PrivateName}, true
	}
	if _, ok := parseSetRef(raw); ok {
		p.semanticErr(lineNo, "masquerade 源地址不支持命名集合（用 private 或具体网段）")
		return ir.Addr{}, false
	}
	addr, msg := parseAddr(raw)
	if msg != "" {
		p.semanticErr(lineNo, "masquerade 源地址不合法：%s", msg)
		return ir.Addr{}, false
	}
	return addr, true
}

// checkMasqueradeIface 校验出接口名；地址形式的 token 与 DSL 关键字一律拒绝，
// 避免把地址或结构关键字写出接口。
func (p *parser) checkMasqueradeIface(lineNo int, name string) bool {
	if isMasqueradeReservedWord(name) {
		p.semanticErr(lineNo, "masquerade 出接口不能使用关键字 %q（不能作为出接口名）", name)
		return false
	}
	if _, msg := parseAddr(name); msg == "" {
		p.semanticErr(lineNo, "masquerade 出接口不能是地址：%q", name)
		return false
	}
	if !ifaceNameRe.MatchString(name) {
		p.semanticErr(lineNo, "网卡名 %q 不合法（允许字母/数字/_.@-，长度 1-15）", name)
		return false
	}
	return true
}

// isMasqueradeReservedWord 报告 token 是否为 DSL 结构关键字/协议名。
// 裸 token 与 -> 右侧都按出接口解析，关键字必须显式拒绝，避免静默生成无效规则。
func isMasqueradeReservedWord(raw string) bool {
	switch strings.ToLower(raw) {
	case "accept", "allow", "drop", "reject", "log", "iface", "private", "masquerade",
		hookPreApplyName, hookPostApplyName,
		"established", "ipv6", "forward",
		"tcp", "udp", "icmp", "tcp4", "tcp6", "udp4", "udp6", "icmp4", "icmp6":
		return true
	default:
		return false
	}
}

// parseDnatEntry 解析 dnat 块内的一行，并追加到 File.Dnats。
func (p *parser) parseDnatEntry(lineNo int, rawLine, text string) {
	if strings.HasSuffix(text, "{") {
		p.syntaxErr(lineNo, "dnat 块内不支持嵌套块")
		return
	}
	entry, ok := p.parseDnat(lineNo, rawLine, text)
	if !ok {
		return
	}
	p.file.Dnats = append(p.file.Dnats, entry)
	p.block.rules++
}

// parseDnat 解析一条入站目的 NAT 规则：
//
//	<匹配部分> -> <目标>
//
// 匹配部分写 iface / 协议 / 源地址 / 目的端口（与动作块无箭头写法一致），
// `->` 右侧是 NAT 目标：只写端口表示改到本机（nft redirect，等价 iptables REDIRECT）：
//
//	iface eth0 udp 20000-50000 -> 443
//
// 目标带地址表示跨机 DNAT；只写地址则保留原端口：
//
//	iface eth0 tcp 8080 -> 10.0.0.5:8080
//	iface eth0 tcp 8080 -> 10.0.0.5
func (p *parser) parseDnat(lineNo int, rawLine, text string) (ir.Dnat, bool) {
	entry := ir.Dnat{Line: lineNo, Raw: rawLine}

	arrow := strings.Index(text, "->")
	if arrow < 0 {
		p.syntaxErr(lineNo, "dnat 条目缺少 ->（如 `iface eth0 udp 20000-50000 -> 443`）")
		return entry, false
	}
	if strings.Contains(text[arrow+2:], "->") {
		p.syntaxErr(lineNo, "dnat 条目只能有一个 ->")
		return entry, false
	}
	matchText := strings.TrimSpace(text[:arrow])
	targetText := strings.TrimSpace(text[arrow+2:])
	if matchText == "" {
		p.syntaxErr(lineNo, "-> 左侧缺少匹配部分（iface / 协议 / 源地址 / 目的端口）")
		return entry, false
	}
	if targetText == "" {
		p.syntaxErr(lineNo, "-> 右侧缺少 NAT 目标（本机写端口 443；跨机写 10.0.0.5:8080）")
		return entry, false
	}

	iface, src, proto, ports, ok := p.parseDnatMatch(lineNo, matchText)
	if !ok {
		return entry, false
	}
	target, ok := p.parseDnatTarget(lineNo, targetText)
	if !ok {
		return entry, false
	}
	entry.Iface = iface
	entry.Src = src
	entry.Proto = proto
	entry.Ports = ports
	entry.Target = target
	return entry, true
}

// parseDnatMatch 解析 -> 左侧的匹配部分：iface / 协议 / 源地址 / 目的端口。
//
// 与动作块规则不同，-> 右侧被 NAT 目标占用，左侧没有「目的地址」的位置：
// 地址 token 一律视为源地址（与动作块 `1.1.1.1 -> 80` 的左侧语义一致）。
func (p *parser) parseDnatMatch(lineNo int, text string) (string, ir.Addr, ir.Proto, ir.PortSet, bool) {
	noMatch := func() (string, ir.Addr, ir.Proto, ir.PortSet, bool) {
		return "", ir.Addr{}, ir.ProtoAny, ir.PortSet{}, false
	}

	tokens := mergePortListFragments(splitRuleFields(text))
	iface, tokens, ok := p.extractDnatIface(lineNo, tokens)
	if !ok {
		return noMatch()
	}
	proto, tokens, _, ok := p.extractProtoTokens(lineNo, tokens, ir.ProtoAny, false)
	if !ok {
		return noMatch()
	}

	src := ir.Addr{Any: true}
	haveSrc := false
	var ranges []ir.PortRange
	for _, tok := range tokens {
		if looksLikePortSet(tok) {
			ports, ok := p.parsePorts(lineNo, tok)
			if !ok {
				return noMatch()
			}
			ranges = append(ranges, ports.Ranges...)
			continue
		}
		addr, ok := p.parseSrcToken(lineNo, tok)
		if !ok {
			return noMatch()
		}
		if addr.Named != "" {
			p.semanticErr(lineNo, "dnat 的源地址不支持命名集合引用（写具体网段或 *）")
			return noMatch()
		}
		if haveSrc {
			p.semanticErr(lineNo, "dnat 匹配部分只能写一个源地址（不支持按原目的地址匹配：%q）", tok)
			return noMatch()
		}
		src, haveSrc = addr, true
	}
	if len(ranges) == 0 {
		return iface, src, proto, ir.PortSet{}, true
	}
	return iface, src, proto, ir.PortSet{Ranges: ir.MergePortRanges(ranges)}, true
}

// parseDnatTarget 解析 -> 右侧的 NAT 目标：
//
//	443                → 本机 443（redirect to :443）
//	8000-8100          → 本机端口范围（等长映射）
//	10.0.0.5           → 改目的地址，保留原端口（dnat ip to 10.0.0.5）
//	10.0.0.5:8080      → 改目的地址与端口（dnat ip to 10.0.0.5:8080）
//	[2001:db8::5]:8443 → IPv6 目标地址与端口
func (p *parser) parseDnatTarget(lineNo int, raw string) (ir.DnatTarget, bool) {
	if raw == "" {
		p.syntaxErr(lineNo, "dnat 目标为空")
		return ir.DnatTarget{}, false
	}
	if strings.HasPrefix(raw, "[") {
		return p.parseBracketDnatTarget(lineNo, raw)
	}
	if looksLikePortSet(raw) {
		ports, ok := p.parseDnatTargetPorts(lineNo, raw)
		if !ok {
			return ir.DnatTarget{}, false
		}
		return ir.DnatTarget{Local: true, Ports: ports}, true
	}
	if strings.Count(raw, ":") == 1 {
		idx := strings.IndexByte(raw, ':')
		host, portText := raw[:idx], raw[idx+1:]
		if isIPv4(host) {
			addr, msg := parseAddr(host)
			if msg != "" {
				p.semanticErr(lineNo, "%s", msg)
				return ir.DnatTarget{}, false
			}
			ports, ok := p.parseDnatTargetPorts(lineNo, portText)
			if !ok {
				return ir.DnatTarget{}, false
			}
			return ir.DnatTarget{Addr: addr, Ports: ports}, true
		}
	}
	addr, msg := parseAddr(raw)
	if msg != "" {
		p.semanticErr(lineNo, "dnat 目标无法识别：%q（本机写端口 443；跨机写 10.0.0.5:8080 或 [IPv6]:8080）", raw)
		return ir.DnatTarget{}, false
	}
	if addr.Any {
		p.semanticErr(lineNo, "dnat 目标不能是 *（本机重定向写端口，如 to 443）")
		return ir.DnatTarget{}, false
	}
	if strings.Contains(raw, "/") {
		p.semanticErr(lineNo, "dnat 目标不能是网段（%q）", raw)
		return ir.DnatTarget{}, false
	}
	return ir.DnatTarget{Addr: addr}, true
}

// parseBracketDnatTarget 解析 `[IPv6]` 或 `[IPv6]:端口` 形式的目标。
func (p *parser) parseBracketDnatTarget(lineNo int, raw string) (ir.DnatTarget, bool) {
	end := strings.IndexByte(raw, ']')
	if end < 0 {
		p.syntaxErr(lineNo, "IPv6 方括号未闭合")
		return ir.DnatTarget{}, false
	}
	addr, msg := parseAddr(raw[1:end])
	if msg != "" {
		p.semanticErr(lineNo, "%s", msg)
		return ir.DnatTarget{}, false
	}
	if addr.Family != ir.FamilyIPv6 {
		p.semanticErr(lineNo, "方括号只能用于 IPv6 地址")
		return ir.DnatTarget{}, false
	}
	rest := raw[end+1:]
	if rest == "" {
		return ir.DnatTarget{Addr: addr}, true
	}
	if !strings.HasPrefix(rest, ":") {
		p.syntaxErr(lineNo, "方括号地址后只能跟 :端口")
		return ir.DnatTarget{}, false
	}
	ports, ok := p.parseDnatTargetPorts(lineNo, rest[1:])
	if !ok {
		return ir.DnatTarget{}, false
	}
	return ir.DnatTarget{Addr: addr, Ports: ports}, true
}

// parseDnatTargetPorts 解析 NAT 目标端口：只允许一个端口或一个范围（端口映射必须一一对应）。
func (p *parser) parseDnatTargetPorts(lineNo int, raw string) (ir.PortSet, bool) {
	ports, ok := p.parsePorts(lineNo, raw)
	if !ok {
		return ir.PortSet{}, false
	}
	if len(ports.Ranges) != 1 {
		p.semanticErr(lineNo, "dnat 目标端口只能是一个端口或一个范围（如 443 / 8000-8100）")
		return ir.PortSet{}, false
	}
	return ports, true
}

// parseBlockShortRule 解析块内无箭头规则：src [proto] [log] [动作]，等价 src -> *://*:*。
func (p *parser) parseBlockShortRule(lineNo int, rawLine, text string, verdict ir.Verdict) {
	fields := splitRuleFields(text)
	log := false
	n := len(fields)
	if n > 0 {
		last := strings.ToLower(fields[n-1])
		if last == "log" {
			log = true
			n--
		} else if v, ok := parseVerdict(fields[n-1]); ok {
			if v != verdict {
				p.semanticErr(lineNo, "块内规则动作必须与块头一致（块为 %s）", verdict)
				return
			}
			n--
			if n > 0 && strings.EqualFold(fields[n-1], "log") {
				log = true
				n--
			}
		}
	}
	matchTokens := mergePortListFragments(fields[:n])
	if hasIfaceToken(matchTokens) {
		p.syntaxErr(lineNo, "iface 只能单独写成规则（如 `accept { iface eth0 }`），不能与其他匹配条件组合")
		return
	}
	proto, rest, _, ok := p.extractProtoTokens(lineNo, matchTokens, ir.ProtoAny, false)
	if !ok {
		return
	}
	if len(rest) > 0 && hasPortSemantics(rest) {
		// 含端口的 token 不可能是源地址：视为隐式 * 源的目的地址/端口。
		dst, ports, ok := p.parseRhsMatchTokens(lineNo, rest)
		if !ok {
			return
		}
		p.appendRule(lineNo, rawLine, "", ir.Addr{Any: true}, dst, proto, ports, log, false, verdict)
		p.block.rules++
		return
	}
	if len(rest) == 0 {
		// 只有协议 token（如 `accept{ tcp4 }`）：隐式 * 源，等价 `* -> tcp4`。
		if proto == ir.ProtoAny {
			p.syntaxErr(lineNo, "块内无箭头写法缺少匹配部分")
			return
		}
		p.appendRule(lineNo, rawLine, "", ir.Addr{Any: true}, ir.Addr{Any: true}, proto, ir.PortSet{}, log, false, verdict)
		p.block.rules++
		return
	}
	if len(rest) != 1 {
		p.syntaxErr(lineNo, "块内无箭头写法只能写「协议? 源地址」或「协议? 端口」")
		return
	}
	src, ok := p.parseSrcToken(lineNo, rest[0])
	if !ok {
		return
	}
	p.appendRule(lineNo, rawLine, "", src, ir.Addr{Any: true}, proto, ir.PortSet{}, log, false, verdict)
	p.block.rules++
}

// hasPortSemantics 判断无箭头写法的匹配 token 中是否包含端口语义
// （纯端口、addr:port、[v6]:port）。由于本语法不存在源端口，
// 含端口的 token 不可能是源地址，可安全地按「隐式 * 源的目的地址」解析。
func hasPortSemantics(tokens []string) bool {
	for _, tok := range tokens {
		if looksLikePortSet(tok) {
			return true
		}
		if strings.HasPrefix(tok, "[") {
			end := strings.IndexByte(tok, ']')
			if end < 0 || end+1 >= len(tok) || tok[end+1] != ':' {
				continue
			}
			if looksLikePortSet(tok[end+2:]) {
				return true
			}
			continue
		}
		if strings.Count(tok, ":") == 1 {
			idx := strings.IndexByte(tok, ':')
			if looksLikePortSet(tok[idx+1:]) {
				return true
			}
		}
	}
	return false
}

// protoWord 识别协议 token。
func protoWord(raw string) (ir.Proto, bool) {
	switch strings.ToLower(raw) {
	case "tcp":
		return ir.ProtoTCP, true
	case "udp":
		return ir.ProtoUDP, true
	case "icmp":
		return ir.ProtoICMP, true
	case "tcp4":
		return ir.ProtoTCP4, true
	case "tcp6":
		return ir.ProtoTCP6, true
	case "udp4":
		return ir.ProtoUDP4, true
	case "udp6":
		return ir.ProtoUDP6, true
	case "icmp4":
		return ir.ProtoICMP4, true
	case "icmp6":
		return ir.ProtoICMP6, true
	default:
		return ir.ProtoAny, false
	}
}

// extractProtoTokens 从 tokens 中移除协议 token；found 记录此前是否已出现过协议。
func (p *parser) extractProtoTokens(lineNo int, tokens []string, proto ir.Proto, found bool) (ir.Proto, []string, bool, bool) {
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		if pw, ok := protoWord(tok); ok {
			if found {
				p.semanticErr(lineNo, "协议 token 只能出现一次")
				return proto, nil, found, false
			}
			proto, found = pw, true
			continue
		}
		out = append(out, tok)
	}
	return proto, out, found, true
}

// hasIfaceToken 报告 tokens 中是否出现 iface 关键字（只允许独立规则形式）。
func hasIfaceToken(tokens []string) bool {
	for _, tok := range tokens {
		if strings.EqualFold(tok, "iface") {
			return true
		}
	}
	return false
}

// extractDnatIface 取出 dnat 匹配部分里的 `iface <网卡名>` 组合。
//
// 动作块要求 iface 独立成行（D45），dnat 块需要 `iface eth0 udp 20000-50000 -> 443`
// 这类组合，因此单独提取。iface 可出现在匹配部分任意位置，但只能出现一次。
func (p *parser) extractDnatIface(lineNo int, tokens []string) (string, []string, bool) {
	for i, tok := range tokens {
		if !strings.EqualFold(tok, "iface") {
			continue
		}
		if i+1 >= len(tokens) {
			p.syntaxErr(lineNo, "iface 后面缺少网卡名")
			return "", nil, false
		}
		name := tokens[i+1]
		if !ifacePatternRe.MatchString(name) {
			p.semanticErr(lineNo, "网卡名 %q 不合法（允许字母/数字/_.@-，可带尾缀 *，长度 1-15）", name)
			return "", nil, false
		}
		rest := make([]string, 0, len(tokens)-2)
		rest = append(rest, tokens[:i]...)
		rest = append(rest, tokens[i+2:]...)
		if hasIfaceToken(rest) {
			p.syntaxErr(lineNo, "iface 只能出现一次")
			return "", nil, false
		}
		return name, rest, true
	}
	return "", tokens, true
}

// mergePortListFragments 把被空白拆开的裸端口列表片段拼回去（80, 443 → 80,443）。
func mergePortListFragments(tokens []string) []string {
	out := make([]string, 0, len(tokens))
	for i := 0; i < len(tokens); i++ {
		cur := tokens[i]
		for strings.HasSuffix(cur, ",") && i+1 < len(tokens) {
			i++
			cur += tokens[i]
		}
		out = append(out, cur)
	}
	return out
}

// parseSrcToken 解析源地址（不允许带端口）。
func (p *parser) parseSrcToken(lineNo int, raw string) (ir.Addr, bool) {
	if strings.EqualFold(raw, "masquerade") {
		p.semanticErr(lineNo, "masquerade 只能写成独立块，不能作为规则的一部分")
		return ir.Addr{}, false
	}
	if strings.EqualFold(raw, ir.PrivateName) {
		p.semanticErr(lineNo, "private 只能单独成行（表示私有源地址），不能与其他匹配条件组合")
		return ir.Addr{}, false
	}
	if strings.Contains(raw, "://") {
		p.syntaxErr(lineNo, "`://` 语法已移除：协议请写成独立 token（如 `tcp 1.1.1.1 -> 80`）")
		return ir.Addr{}, false
	}
	if name, ok := parseSetRef(raw); ok {
		return ir.Addr{Named: name, Family: ir.FamilyAny}, true
	}
	if setNameRe.MatchString(raw) {
		p.semanticErr(lineNo, "地址 %q 不合法（命名集合引用要加 @ 前缀，如 @%s）", raw, raw)
		return ir.Addr{}, false
	}
	src, msg := parseAddr(raw)
	if msg != "" {
		if strings.Contains(raw, ":") {
			p.semanticErr(lineNo, "源地址不能带端口：%s", msg)
		} else {
			p.semanticErr(lineNo, "%s", msg)
		}
		return ir.Addr{}, false
	}
	return src, true
}

// tokenKind 是右侧匹配 token 的类别。
type tokenKind uint8

const (
	tokenAddr tokenKind = iota
	tokenPort
	tokenAddrPort
)

// parseRhsMatchTokens 把右侧匹配 token 归类为目的地与端口。
// 目的地地址最多一个；端口 token 可以多个（自动取并集）。
func (p *parser) parseRhsMatchTokens(lineNo int, tokens []string) (ir.Addr, ir.PortSet, bool) {
	dst := ir.Addr{Any: true}
	var ranges []ir.PortRange
	haveAddr := false

	for _, tok := range tokens {
		kind, addrVal, portVal, ok := p.classifyToken(lineNo, tok)
		if !ok {
			return ir.Addr{}, ir.PortSet{}, false
		}
		switch kind {
		case tokenAddr:
			if haveAddr {
				p.semanticErr(lineNo, "目的地址只能出现一次")
				return ir.Addr{}, ir.PortSet{}, false
			}
			dst, haveAddr = addrVal, true
		case tokenPort:
			ranges = append(ranges, portVal.Ranges...)
		case tokenAddrPort:
			if haveAddr {
				p.semanticErr(lineNo, "目的地址只能出现一次")
				return ir.Addr{}, ir.PortSet{}, false
			}
			dst, haveAddr = addrVal, true
			ranges = append(ranges, portVal.Ranges...)
		}
	}
	var ports ir.PortSet
	if len(ranges) > 0 {
		ports = ir.PortSet{Ranges: ir.MergePortRanges(ranges)}
	}
	return dst, ports, true
}

// classifyToken 判断单个右侧 token 是地址、端口，还是「地址:端口」。
func (p *parser) classifyToken(lineNo int, raw string) (tokenKind, ir.Addr, ir.PortSet, bool) {
	if strings.Contains(raw, "://") {
		p.syntaxErr(lineNo, "`://` 语法已移除：协议请写成独立 token，目的地址直接写（如 `tcp 10.0.0.1:80`）")
		return tokenAddr, ir.Addr{}, ir.PortSet{}, false
	}
	if strings.EqualFold(raw, "masquerade") {
		p.semanticErr(lineNo, "masquerade 只能写成独立块，不能作为规则的一部分")
		return tokenAddr, ir.Addr{}, ir.PortSet{}, false
	}
	if strings.EqualFold(raw, ir.PrivateName) || strings.HasPrefix(strings.ToLower(raw), ir.PrivateName+":") {
		p.semanticErr(lineNo, "private 只能单独成行（表示私有源地址），不能作为目的地址")
		return tokenAddr, ir.Addr{}, ir.PortSet{}, false
	}
	if name, ok := parseSetRef(raw); ok {
		p.semanticErr(lineNo, "命名集合 @%s 只能作为源地址（如 `@%s -> 80`）", name, name)
		return tokenAddr, ir.Addr{}, ir.PortSet{}, false
	}
	if strings.HasPrefix(raw, "[") {
		end := strings.IndexByte(raw, ']')
		if end < 0 {
			p.syntaxErr(lineNo, "IPv6 方括号未闭合")
			return tokenAddr, ir.Addr{}, ir.PortSet{}, false
		}
		addrText := raw[1:end]
		if addrText == "" || addrText == "*" {
			p.semanticErr(lineNo, "方括号内必须是 IPv6 地址或 CIDR")
			return tokenAddr, ir.Addr{}, ir.PortSet{}, false
		}
		dst, msg := parseAddr(addrText)
		if msg != "" {
			p.semanticErr(lineNo, "%s", msg)
			return tokenAddr, ir.Addr{}, ir.PortSet{}, false
		}
		if dst.Family != ir.FamilyIPv6 {
			p.semanticErr(lineNo, "方括号只能用于 IPv6 地址")
			return tokenAddr, ir.Addr{}, ir.PortSet{}, false
		}
		after := raw[end+1:]
		if after == "" {
			return tokenAddr, dst, ir.PortSet{}, true
		}
		if !strings.HasPrefix(after, ":") {
			p.syntaxErr(lineNo, "方括号地址后只能跟 :端口")
			return tokenAddr, ir.Addr{}, ir.PortSet{}, false
		}
		ports, ok := p.parsePorts(lineNo, after[1:])
		if !ok {
			return tokenAddr, ir.Addr{}, ir.PortSet{}, false
		}
		return tokenAddrPort, dst, ports, true
	}
	if looksLikePortSet(raw) {
		ports, ok := p.parsePorts(lineNo, raw)
		if !ok {
			return tokenAddr, ir.Addr{}, ir.PortSet{}, false
		}
		return tokenPort, ir.Addr{}, ports, true
	}
	if strings.Count(raw, ":") == 1 {
		idx := strings.IndexByte(raw, ':')
		host, portText := raw[:idx], raw[idx+1:]
		if host == "*" || isIPv4(host) {
			dst := ir.Addr{Any: true}
			if host != "*" {
				dst, _ = parseAddr(host)
			}
			ports, ok := p.parsePorts(lineNo, portText)
			if !ok {
				return tokenAddr, ir.Addr{}, ir.PortSet{}, false
			}
			return tokenAddrPort, dst, ports, true
		}
		if strings.Contains(host, ".") {
			p.semanticErr(lineNo, "地址 %q 不是合法的 IPv4/CIDR", host)
			return tokenAddr, ir.Addr{}, ir.PortSet{}, false
		}
		if name, ok := parseSetRef(host); ok {
			p.semanticErr(lineNo, "命名集合 @%s 只能作为源地址，不能写成 %q", name, raw)
			return tokenAddr, ir.Addr{}, ir.PortSet{}, false
		}
	}
	if dst, msg := parseAddr(raw); msg == "" {
		return tokenAddr, dst, ir.PortSet{}, true
	}
	if isIdentifierWord(raw) {
		p.semanticErr(lineNo, "未知协议 token %q（tcp|udp|icmp）", raw)
		return tokenAddr, ir.Addr{}, ir.PortSet{}, false
	}
	p.syntaxErr(lineNo, "目的地址/端口写法无法识别：%q", raw)
	return tokenAddr, ir.Addr{}, ir.PortSet{}, false
}

func (p *parser) parsePorts(lineNo int, raw string) (ir.PortSet, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		p.syntaxErr(lineNo, "端口为空")
		return ir.PortSet{}, false
	}
	if raw == "*" {
		return ir.PortSet{}, true
	}

	items, msg := splitPortItems(raw)
	if msg != "" {
		p.syntaxErr(lineNo, "%s", msg)
		return ir.PortSet{}, false
	}

	ranges := make([]ir.PortRange, 0, len(items))
	for _, item := range items {
		lo, hi, msg := parsePortItem(item)
		if msg != "" {
			p.semanticErr(lineNo, "%s", msg)
			return ir.PortSet{}, false
		}
		ranges = append(ranges, ir.PortRange{Lo: lo, Hi: hi})
	}
	return ir.PortSet{Ranges: ir.MergePortRanges(ranges)}, true
}

func (p *parser) appendRule(lineNo int, rawLine, iface string, src, dst ir.Addr, proto ir.Proto, ports ir.PortSet, log, logOnly bool, verdict ir.Verdict) {
	p.file.Rules = append(p.file.Rules, ir.Rule{
		Line:    lineNo,
		Raw:     rawLine,
		Iface:   iface,
		Src:     src,
		Dst:     dst,
		Proto:   proto,
		Ports:   ports,
		Log:     log,
		LogOnly: logOnly,
		Verdict: verdict,
	})
}

func (p *parser) checkFamilies(lineNo int, src, dst ir.Addr) bool {
	if src.HasFamily() && dst.HasFamily() && src.Family != dst.Family {
		hint := ""
		if src.Family == ir.FamilyIPv6 || dst.Family == ir.FamilyIPv6 {
			hint = "（如需给 IPv6 地址指定端口，请用方括号写成 [地址]:端口）"
		}
		p.semanticErr(lineNo, "源地址与目的地址的地址族不一致（v4 与 v6 不能混写）%s", hint)
		return false
	}
	return true
}

func (p *parser) syntaxErr(lineNo int, format string, args ...any) {
	p.errs = append(p.errs, errs.NewError(p.fileName, lineNo, 0, errs.CategorySyntax, errs.CodeSyntax, format, args...))
}

func (p *parser) semanticErr(lineNo int, format string, args ...any) {
	p.errs = append(p.errs, errs.NewError(p.fileName, lineNo, 0, errs.CategorySemantic, errs.CodeSemantic, format, args...))
}

func (p *parser) directiveErr(lineNo int, format string, args ...any) {
	p.errs = append(p.errs, errs.NewError(p.fileName, lineNo, 0, errs.CategorySemantic, errs.CodeDirective, format, args...))
}

// splitRuleFields 按空白切分规则右侧，但保留 {} 端口列表内部的空白。
func splitRuleFields(s string) []string {
	var fields []string
	var cur strings.Builder
	depth := 0
	for _, r := range s {
		switch {
		case r == '{':
			depth++
			cur.WriteRune(r)
		case r == '}':
			if depth > 0 {
				depth--
			}
			cur.WriteRune(r)
		case unicode.IsSpace(r) && depth == 0:
			if cur.Len() > 0 {
				fields = append(fields, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		fields = append(fields, cur.String())
	}
	return fields
}

// splitPortItems 拆分端口列表：支持 {80,443} 与裸写的 80,443，元素内部允许空格。
func splitPortItems(raw string) ([]string, string) {
	inner := raw
	if strings.HasPrefix(inner, "{") {
		if !strings.HasSuffix(inner, "}") {
			return nil, "端口列表缺少右花括号"
		}
		inner = strings.TrimSpace(inner[1 : len(inner)-1])
	}
	if inner == "" {
		return nil, "端口列表为空"
	}
	parts := strings.Split(inner, ",")
	items := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, "端口列表含空元素"
		}
		items = append(items, part)
	}
	return items, ""
}

// looksLikePortSet 判断一段文本是否是端口/范围/列表，用于「只写端口」简写。
func looksLikePortSet(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "{") {
		if !strings.HasSuffix(s, "}") {
			return false
		}
		s = strings.TrimSpace(s[1 : len(s)-1])
		if s == "" {
			return true // 交由 parsePorts 报「端口列表为空」
		}
	}
	parts := strings.Split(s, ",")
	for _, item := range parts {
		item = strings.TrimSpace(item)
		if item == "" {
			// 空端口项（如 "80," / "80,,443"）仍视为端口列表，
			// 交由 parsePorts 报出精确的「含空元素」错误。
			return len(parts) > 1
		}
		if !portItemRe.MatchString(item) {
			return false
		}
	}
	return true
}

// isSetKeywordLine 识别误写成 `set NAME { ... }` 的命名集合块，给出明确迁移提示。
func isSetKeywordLine(text string) bool {
	idx := strings.IndexByte(text, '{')
	if idx < 0 {
		return false
	}
	fields := strings.Fields(text[:idx])
	return len(fields) == 2 && strings.EqualFold(fields[0], "set")
}

// atSetDefinition 识别误用 @ 前缀的定义块头（`@ABC {` / `@ABC { 1.1.1.1 }`），
// 返回去掉 @ 的名字；@ 只用于规则里的引用。
func atSetDefinition(text string) (string, bool) {
	var head string
	switch {
	case strings.HasSuffix(text, "{"):
		head = strings.TrimSuffix(text, "{")
	case strings.HasSuffix(text, "}"):
		idx := strings.IndexByte(text, '{')
		if idx < 0 {
			return "", false
		}
		head = text[:idx]
	default:
		return "", false
	}
	name := strings.TrimSpace(head)
	if _, ok := parseSetRef(name); !ok {
		return "", false
	}
	return strings.TrimPrefix(name, "@"), true
}

// parseSetRef 解析命名集合引用：必须以 @ 开头（`@WHITELIST`），返回去掉前缀的名字。
// private 是独立规则关键字，不走这里。
func parseSetRef(raw string) (string, bool) {
	name, ok := strings.CutPrefix(raw, "@")
	if !ok || !setNameRe.MatchString(name) {
		return "", false
	}
	return name, true
}

// parseAddr 解析 * / IPv4 / IPv6 / CIDR，返回规范化文本。
// 族判定按书写形式保留（IPv4-mapped IPv6 仍视为 IPv6，不会被折叠成 IPv4）。
func parseAddr(raw string) (ir.Addr, string) {
	if raw == "*" {
		return ir.Addr{Any: true}, ""
	}
	if strings.Contains(raw, "/") {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return ir.Addr{}, fmt.Sprintf("地址 %q 不是合法的 CIDR", raw)
		}
		prefix = prefix.Masked()
		family := ir.FamilyIPv6
		if prefix.Addr().Is4() {
			family = ir.FamilyIPv4
		}
		return ir.Addr{Family: family, Value: prefix.String()}, ""
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return ir.Addr{}, fmt.Sprintf("地址 %q 不合法", raw)
	}
	family := ir.FamilyIPv6
	if addr.Is4() {
		family = ir.FamilyIPv4
	}
	return ir.Addr{Family: family, Value: addr.String()}, ""
}

func isIPv4(raw string) bool {
	addr, msg := parseAddr(raw)
	return msg == "" && addr.Family == ir.FamilyIPv4
}

// hasASCIILetter 报告 s 是否含 ASCII 字母，用于区分裸出接口名与像地址的 token。
func hasASCIILetter(s string) bool {
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return true
		}
	}
	return false
}

func parsePortItem(item string) (uint16, uint16, string) {
	if strings.Contains(item, "-") {
		parts := strings.Split(item, "-")
		if len(parts) != 2 {
			return 0, 0, fmt.Sprintf("端口范围 %q 不合法", item)
		}
		lo, msg := parsePortNumber(parts[0])
		if msg != "" {
			return 0, 0, msg
		}
		hi, msg := parsePortNumber(parts[1])
		if msg != "" {
			return 0, 0, msg
		}
		if lo > hi {
			return 0, 0, fmt.Sprintf("端口范围 %q 起点大于终点", item)
		}
		return lo, hi, ""
	}
	n, msg := parsePortNumber(item)
	if msg != "" {
		return 0, 0, msg
	}
	return n, n, ""
}

func parsePortNumber(raw string) (uint16, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, "端口为空"
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Sprintf("端口 %q 不是数字", raw)
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Sprintf("端口 %q 越界（1-65535）", raw)
	}
	return uint16(n), ""
}

// parseVerdict 把动作词映射为裁决；allow 是 accept 的别名（大小写不敏感）。
func parseVerdict(raw string) (ir.Verdict, bool) {
	switch strings.ToLower(raw) {
	case "accept", "allow":
		return ir.VerdictAccept, true
	case "drop":
		return ir.VerdictDrop, true
	case "reject":
		return ir.VerdictReject, true
	default:
		return ir.VerdictAccept, false
	}
}

func parseAutoOff(raw string) (bool, bool) {
	switch strings.ToLower(raw) {
	case "auto":
		return true, true
	case "off":
		return false, true
	default:
		return false, false
	}
}

func isDirective(name string) bool {
	_, ok := directiveNames[name]
	return ok
}

func isVerdictWord(word string) bool {
	_, ok := parseVerdict(word)
	return ok
}

// looksLikeUnknownDirective 识别「<标识符> <疑似指令参数>」的块外行（如 `bogus auto`），
// 以便报「未知指令」而不是笼统的语法错误。allow 已是合法动作词，不再列入。
func looksLikeUnknownDirective(fields []string) bool {
	if len(fields) < 2 {
		return false
	}
	if !isIdentifierWord(fields[0]) {
		return false
	}
	switch strings.ToLower(fields[1]) {
	case "deny", "auto", "off":
		return true
	default:
		return false
	}
}

func isIdentifierWord(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if i == 0 {
			if !unicode.IsLetter(r) {
				return false
			}
			continue
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '_' {
			return false
		}
	}
	return true
}
