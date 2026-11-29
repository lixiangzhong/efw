# 部署与运行

[← 返回 README](../README.md) · DSL 语法见 [DSL 参考](dsl.md)

## 部署参数

```bash
efw compile \
  --table efw --chain input --priority filter \
  --log-prefix "efw: " \
  -o /etc/nftables.d/efw.nft rules.acl
```

| 参数 | 默认 | 说明 |
|:--|:--|:--|
| `-c, --check` | 关 | 只检查 DSL（**仅根命令**，即 `efw -c <file>`；完整编译校验，不产出产物；成功静默；与 `-o` 互斥） |
| `-f, --file` | — | 显式指定 DSL 文件（等价 `efw <file>` 位置参数） |
| `--table` | `efw` | table 名，不能是 nft 关键字 |
| `--chain` | `input` | chain 名，不能是 nft 关键字；也不能是 `forward` / `postrouting`（与内置链冲突） |
| `--hook` | `input` | v1 仅支持 input |
| `--priority` | `-99` | input 与 forward 链的 priority：`raw`/`mangle`/`filter`/`security`/`dstnat`/`srcnat` 或 32 位整数（关键字统一小写）；ACL 的 `priority` 指令在未显式指定时生效 |
| `--log-prefix` | `"efw: "` | 原样输出；非空，不得含引号/反斜杠/控制字符 |
| `--stamp` | 关 | 产物头追加生成时间（会破坏确定性） |
| `--quiet` | 关 | 抑制 warning |

退出码：`0` 成功（可有 warning）/ `1` 编译错误 / `2` 用法错误或 apply 环境失败（nft 缺失、权限不足、nft 执行失败，`E104`）。`-c/--check` 沿用同一套退出码：通过 `0`（静默）、检查不通过 `1`、参数错误 `2`。错误统一为 `<file>:<line>:<col>: <category>: <code>: <message>`。

## 只检查（-c/--check）

`efw -c rules.acl` 只做完整编译校验（解析 + 语义 + 产物生成），不写任何文件、不接触内核：

```bash
efw -c rules.acl
cat rules.acl | efw -c          # 也支持 stdin
```

- 通过时静默（warning 仍按 `--quiet` 规则打印），退出码 `0`；不通过时输出错误，退出码 `1`。
- 检查口径与 `compile`/`apply` 相同：缺兜底、地址族冲突、命名集合未定义等语义问题都会报出，不只是语法。
- 与 `-o/--output` 互斥（E103）；`--table`/`--chain` 等部署参数校验照常生效。
- 只覆盖 DSL 层；nft 层确认仍用 `nft -c -f rules.nft` 或 `efw apply`（apply 内部会自动跑 `nft -c`）。

## 直接应用（apply）

`apply` 在编译成功后调用系统 `nft` 把规则应用到内核，**重复执行等于覆盖**：

```bash
efw apply rules.acl            # 文件
efw apply -f rules.acl         # 等价
cat rules.acl | efw apply      # stdin
```

执行流程：

1. 编译 DSL（告警照常输出到 stderr；编译错误 exit 1，不触碰内核）。
2. 用 `nft list tables` 探测 `table inet <table>`：已存在则把 `delete table` 与新定义合成**同一批次**（原子替换）。
3. 对该批次执行 `nft -c -f /dev/stdin` 校验（`/dev/stdin` 替代 `-f -`，兼容 0.8）；校验的是最终批次，二次 apply 不会因表已存在而误报。
4. `nft -f` 应用同一批次；成功时静默（无状态输出，exit 0），失败时旧表不变，warning 与失败才写 stderr。

约束与边界：

- 需要 root 或 `CAP_NET_ADMIN`；nft 缺失/权限不足/应用失败 → `E104`，exit 2。
- **旧版 nft（<1.0）**：用独立命令 `efw-nft08`（`cmd/efw-nft08`），CLI 参数与 apply 流程相同，产物固定为 0.8 方言；`efw` 本身不再提供 `--compat`。`masquerade` 在 `efw-nft08` 下直接报 `E102`（inet 族 NAT 需内核 ≥5.2）。nft 0.8 的 `ct original` 实测可用。
- `efw` 与 `efw-nft08` 共用 apply 传输层（`/dev/stdin`、`nft list tables`、含 `delete` 的最终批次校验），差异只在编译产物方言。
- 只替换自己的 `table inet <table>`，不执行 `flush ruleset`，不碰容器运行时（Docker/Podman）的链；nft 批次是原子的，失败不会留下半套规则。
- apply 不做自动备份——规则源文件就是唯一事实来源；`-o/--output` 只属于 `compile`，`apply` 不接受。需要「已生效规则」快照时在 apply 之后单独存一份（如 `efw compile -f /etc/fw.sh -o /etc/nftables.d/efw.nft` 或 `nft list ruleset > ...`），而不是写进 ACL。
- 与 `/etc/fw.sh` 的差异：efw 默认全局生效（可用独立 `iface <网卡名>` 规则按入口网卡整卡放行/拒绝），也不使用 ipset。
- shebang 用法：`#!/usr/local/bin/efw apply`；`rc.local` 直接调用同一文件即可开机重建。想沿用 `/etc/fw.sh` 的习惯，把 ACL 写到 `/etc/fw.sh`、首行加同一 shebang 并 `chmod +x`，之后照旧「编辑 → 执行」。

## 默认零来源信任（只放行 loopback）

efw 在 input 链首**只**自动放行 loopback，不做任何来源网段的内置信任：

```nft
iifname "lo" accept
```

- **默认放行 `lo`**：input 链首生成 `iifname "lo" accept`，本机访问自身公网/内网地址不再需要把自身 IP 写进 ACL；forward 链不生成（本机流量不经过 forward）。
- **其余来源全部走 ACL**：RFC1918（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）、CGNAT（`100.64.0.0/10`，常见于 Tailscale/云 VPC）、IPv4/IPv6 link-local、IPv6 ULA（`fc00::/7`，Docker 开 IPv6 时的容器地址池）都不再隐式放行，需要时显式写：
  - 内网：`private`（独立一行，RFC1918 + ULA）或具体网段（例如 DB 客户端连本机 MariaDB）；
  - Tailscale/VPN：`iface tailscale0`（按 `ip -br link` 的实际网卡名，也可写 `tailscale*`）；
  - 容器：`iface br-*` + `iface docker0`（见 README「容器访问宿主机」）。
- **容器来源不按网段放行**：efw 不探测 Docker/Podman 网段；需要信任容器时在 ACL 显式写 `iface br-*`（Docker 自定义网络）和 `iface docker0`（默认 bridge），按入口网桥判定，Docker 换地址池也不受影响。
- `iface` 生成 `iifname "<name>"`，input 与 forward 都生效；forward 侧是 `ct status dnat iifname "<name>"`，所以容器→宿主发布端口（hairpin）也能放行。
- rootless Podman 没有宿主侧 DNAT（pasta/slirp4netns + 用户态端口转发）：发布端口由宿主进程监听，落在 input 链的端口 ACL 里；容器访问宿主服务的源地址是宿主地址或 loopback，若被拦需在 ACL 显式放行。
- 需要按入口网卡整卡放行/拒绝时，单独写一条 `iface <网卡名>` 规则（支持尾缀 `*` 通配，如 `iface br-*`；可加 `log`；不能与源/端口组合）；不写 iface 即不限定，多网卡/网卡改名都不影响。
- **IPv6 策略（`ipv6 auto|off`）**：默认 `ipv6 auto` 在兜底为 `drop`/`reject` 时自动放行 NDP（RS/RA/NS/NA）、MLD 查询、ICMPv6 错误报文（含 PMTUD 依赖的 packet-too-big）与 DHCPv6 客户端；写 `ipv6 off` 时不放行上述基础设施流量，并在 `lo` 与 `established,related` 之后注入 `meta nfproto ipv6 drop`（forward 链为 `ct status dnat meta nfproto ipv6 drop`），双栈原语只展开 IPv4，显式 IPv6 规则直接报错（E102）。
- 残余风险：显式放行的来源仍可能被伪造；`rp_filter=0` 时建议开启反向路径过滤（`sysctl -w net.ipv4.conf.all.rp_filter=1`）。

> Tailscale 的 `ts-input` 链对 `100.64.0.0/10` 的 accept **不是终结动作**，同 hook 上 efw 的兜底 `drop` 仍然生效：tailnet 访问必须在 ACL 里显式写 `iface tailscale0`，不能依赖 Tailscale 自己的规则。

## 容器发布端口（forward 链）

Docker/Podman（rootful）的发布端口（`-p 8080:80`）走的是 **DNAT + FORWARD**，流量不会经过 INPUT。efw 默认同时生成两条链；容器来源由 ACL 的 `iface br-*` / `iface docker0` 显式信任，其余外部来源进入下列过滤。ACL 里的 `-> 8080` 既允许宿主 8080，也允许所有 8080 的发布端口：

| 链 | hook / priority | 匹配语义 |
|:--|:--|:--|
| `input` | `input` / `-99`（默认；可被 ACL `priority` 指令或 `--priority` 覆盖） | 宿主本机端口（dport） |
| `forward` | `forward` / 与 input 同一生效值 | 仅 `ct status dnat` 流量；端口按**宿主发布端口**匹配（`ct original proto-dst`），目的地址按 DNAT 前地址匹配（`ct original ip daddr`） |

forward 链产物：

```nft
chain forward {
    type filter hook forward priority -99; policy accept;

    ct state established,related accept

    ct status dnat ip saddr 1.1.1.0/24 meta l4proto { tcp, udp } ct original proto-dst 8080 accept

    ct status dnat drop      # default deny：未命中的发布端口流量丢弃
}
```

说明：

- `default deny` 的兜底在 forward 侧自动变成 `ct status dnat <verdict>`，**只影响 DNAT 转发流量**；容器出站、普通路由转发不受影响（链 policy 仍是 `accept`）。
- 不碰容器运行时自己的链（不使用 `DOCKER-USER`），通过 hook priority 抢在 Docker / Netavark 的 filter 规则（priority 0）之前；`drop` 是终结动作，能覆盖运行时的 accept。
- 不需要声明容器网段或容器 IP，端口直接写宿主发布端口；文件头 `forward off` 可关闭 forward 链，退回纯 input 行为。
- `iface <网卡名>` 是独立整卡规则，在 input/forward 两条链都生效（forward 侧即该入口网卡上的 DNAT 流量）。
- 已知边界：host 网络模式的容器、rootless Docker/Podman（无宿主 DNAT）、以及非容器运行时的 DNAT 端口转发也会落入 `ct status dnat` 的作用范围；容器之间的东西向流量不在其列。
- 容器信任只看入口网桥：`iface br-*` 的放行在 forward 侧仍带 `ct status dnat`，**不会改变运行时的隔离结论**——Docker/Netavark 的转发 drop 仍然生效（实测跨网络容器仍被 Docker 隔离拦截）。

## 出站 NAT（masquerade）

`masquerade` 块生成同一张 `table inet <table>` 里的 `postrouting` nat 链，用于把 LAN/私网流量源 NAT 到出口网卡：

```nft
chain postrouting {
    type nat hook postrouting priority 90; policy accept;
    ip saddr 192.168.1.0/24 oifname "eth1" masquerade
}
```

- 优先级 90 **先于** Docker/Netavark/Tailscale 的 srcnat（100）；NAT 首条匹配生效，显式源网段规则优先生效。不要依赖同优先级（100）的跨表顺序。
- 需要内核 ≥ 5.2（`inet` 族 NAT）。已在 nft 1.0.6 / 1.0.9（kernel 6.1 / 6.8）上用 `nft -c` 实测通过；旧内核会在校验阶段失败。
- 需要 `net.ipv4.ip_forward=1`，且 FORWARD 策略允许转发。efw 的 `forward` 链**只匹配 DNAT 流量**，不会为 LAN→WAN 转发自动放行，也不做非 DNAT 转发过滤；若主机 FORWARD 为 DROP（部分 Docker 默认），需另行放行。
- 裸出接口（`masquerade { eth1 }`）会对所有从该口出的流量做 SNAT，包括 Tailscale/Docker 转发的流量；生产建议用源网段限定。
- 只影响新连接：已有 conntrack 条目保持原 NAT 映射；变更后用新连接验证。
- `--chain postrouting` 被禁用（与内置 NAT 链冲突）；没有 `masquerade` 块时不生成该链。
- 验证时可用独立 `--table efw_nat_test` + netns/veth 做「未 NAT → NAT」A/B，测完 `nft delete table inet efw_nat_test`，不碰生产表与 `/etc/fw.sh`。

## 入站目的 NAT（dnat）

`dnat` 块生成同一张 `table inet <table>` 里的 `prerouting` nat 链，用于本机端口重定向（等价 iptables `REDIRECT`）与跨机端口转发（等价 `DNAT`）：

```nft
chain prerouting {
    type nat hook prerouting priority dstnat + 1; policy accept;
    iifname "eth0" udp dport 20000-50000 redirect to :443
}
```

- priority `dstnat + 1`（-99）**晚于** iptables/Docker 的 dstnat（-100）：容器已发布端口先被 Docker DNAT，efw 只处理剩下的流量；不要依赖同优先级下的跨表顺序。
- 本机重定向之后流量进入 `input` 链，目标端口必须显式放行；漏写时编译期给 W5（不阻断编译）。
- `redirect` 会改写目的地址：服务需要原目的信息时用 `IP_RECVORIGDSTADDR` 取回；透明代理场景应评估 TPROXY，而不是靠 dnat 还原。
- 跨机 DNAT 的转发放行落在 `forward` 链（`ct status dnat`），需要 `ip_forward=1` 且 FORWARD 策略允许。
- 需要内核 ≥ 5.2（`inet` 族 NAT）；`efw-nft08` 出现 dnat 直接报 E102。
- 只影响新连接：已有 conntrack 条目保持原映射，验证要用新五元组。
- `--chain prerouting` 被禁用（与内置链冲突）；没有 `dnat` 块时不生成该链。

## 前后置钩子（pre-apply / post-apply）

`efw apply` 与 `efw-nft08 apply` 在 `nft -c` 校验通过后按顺序通过 `/bin/sh -c` 逐行执行 `pre-apply`、原子应用规则（`nft -f`）、再逐行执行 `post-apply`（`compile` / `-c` / `format` 不执行）：

- **严格中止（fail-fast）**：`pre-apply` 任一条失败立即中止且不应用规则（旧表保持不变）；`post-apply` 失败时中止后续命令并报 `E104`（提示「防火墙规则已生效」）。允许失败的命令请显式写 `|| true`。
- **表存在重探测**：若执行过 `pre-apply`，`nft -f` 前会重新探测目标 table 是否存在，兼容前置命令新建或删除表的情况。
- **应急跳过**：`efw apply --no-hooks` / `efw-nft08 apply --no-hooks` 跳过全部钩子、只下发规则。钩子失败会让规则整体无法下发（旧规则继续生效，首次部署则等于未下发任何规则），排障或紧急恢复时用它兜底。
- **执行环境**：钩子工作目录固定为调用者家目录（root 下通常 `/root`，取不到时 `/`），因此相对路径请改用绝对路径；环境变量与 `PATH` 继承调用方（`sudo` 的 `secure_path` 会影响 `sysctl`/`conntrack` 等命令是否可用）。
- **权限边界**：`apply` 具备 root / `CAP_NET_ADMIN` 权限，仅对受信任、权限受控（如 `0600` / `0644` 且属主 root）的 ACL 文件使用钩子块。

## Podman 说明

Podman 与 Docker 的差异集中在网络后端，对 efw 的影响只有网桥名字和发布端口的路径：

| 场景 | 行为 |
|:--|:--|
| rootful（默认 netavark，Podman ≥ 4.0） | 与 Docker 等价：ACL 用 `iface br-*` + `iface docker0` 信任；发布端口在 nat 阶段 DNAT，走 `forward` 链。Podman 默认网络的网桥名通常是 `podman0`，按实际名字显式放行（如 `iface podman0`） |
| rootful + CNI（Podman 3.x） | CNI 网桥通常为 `cni-podman0`，按实际名字放行；Podman 5 起只有 netavark |
| rootless（pasta / slirp4netns） | 没有宿主侧 DNAT，发布端口由用户态转发进程监听，按 `input` 链的端口 ACL 过滤；容器访问宿主服务的源地址是宿主地址/loopback，被拦时在 ACL 显式放行 |

- efw 不做运行时探测；网桥名字可用 `ip -br link` 确认后写进 ACL。
- Podman 的隔离链同样在 filter priority 0，efw 的 `-99` 仍然先决策。
- 与 Docker 相同：默认网络子网（`10.88.0.0/16`、`172.17.0.0/16`）会整段放行。如果宿主的真实内网恰好落在这些网段，需要留意这是「视为内部」而非「仅容器」。
