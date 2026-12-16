# xvs

xvs 是运行在 Linux 上的四层全 NAT 负载均衡器。客户端访问虚拟 IP（VIP）和端口，后端收到来自负载均衡器出口 IP 的请求，回包经同一台负载均衡器还原后发给客户端。

**后端无需将默认网关改为负载均衡节点。** 全 NAT 会将请求源地址改为出口 IP，后端只需能通过已有路由把回包送到这个 IP。同网段可以直接回包，跨网段可沿原网关转发。

Go 守护进程从 YAML 文件读取转发规则，校验配置并挂载 eBPF 程序。TCP 和 UDP 报文在内核的 TCX ingress 路径上完成后端选择、连接跟踪和双向地址转换。修改配置后发送 `SIGHUP` 即可重载，发送 `SIGUSR1` 可在日志中查看转发统计和后端健康状态。

[快速开始](#快速开始) · [启动参数](#启动参数) · [配置重载](#配置重载) · [转发原理](#转发原理) · [配置参考](#配置参考) · [健康检查](#健康检查) · [部署与维护](#部署与维护) · [排查问题](#排查问题) · [开发与验证](#开发与验证)

## 功能与边界

| 功能 | 当前行为 |
| --- | --- |
| 监听 | 多入口网卡，按网卡、完整 IP、端口和协议精确匹配。相同 IP 和端口可分别配置 TCP 与 UDP |
| 双栈 | 同一网卡可同时配置 IPv4 和 IPv6。每条规则的监听、出口和后端使用相同地址族 |
| 出口地址 | 新连接按到后端的 IPv4 或 IPv6 路由选择源 IP |
| 后端选择 | 支持九种算法，包括最少连接、加权最少连接、随机二选一和最短期望延迟。每条监听独立指定后端和权重 |
| 客户端地址 | 可为单条监听启用 PROXY Protocol v2，向支持该协议的后端传递原始地址和端口 |
| 健康检查 | 使用监听协议与各后端的业务端口进行 TCP 建连或 UDP 收发探测，每个后端独立摘除和恢复 |
| 客户端白名单 | 每条监听独立配置源 IP 和 CIDR 过滤，支持 IPv4 和 IPv6 |
| 连接管理 | 共享表容量和超时可配置，主动清理过期映射，可在 bpffs 中保留跨进程重启的连接状态 |
| 路径 MTU 和分片 | 双栈 ICMP 差错通知与 NAT 转换，普通 NAT 分片关联和 IPv4 出口分片 |
| 配置与观测 | YAML 校验、在线重载、连接事件和按需统计日志。可查看 BPF 表占用、端口使用率及后端负载 |

每条转发规则只接受单个监听端口，范围为 `1–65535`。端口 `0`、端口范围均不可用。当前程序没有 XDP 加速、跨地址族转换或 HTTP 路径分流功能。

## 快速开始

下面用一个 HTTP 服务验证 TCP 转发。示例地址只用于说明拓扑，请按实际环境替换。在已有配置的机器上操作前，先备份配置文件。

### 1. 准备网络

| 位置 | 示例地址 | 用途 |
| --- | --- | --- |
| 客户端 | `198.51.100.20` | 从另一台主机或独立网络命名空间访问 VIP |
| 负载均衡器入口 `eth0` | `198.51.100.100/24` | 接收发往 VIP 的 TCP 80 端口请求 |
| 负载均衡器出口 `eth1` | `192.0.2.1/24` | 作为访问后端的源地址，接收后端回包 |
| 后端 | `192.0.2.10:8080` | 提供 HTTP 服务，能够向 `192.0.2.1` 回包 |

确认发往 VIP 的流量能到达 `eth0`，且到后端和客户端的路由都可用。本例可直接将 VIP 配在 `eth0` 上，也可交给 [Keepalived 管理](#使用-keepalived-管理-vip)。检查到后端的路由能否选出预期的 `src`。

```sh
ip -br addr
ip -4 route get 192.0.2.10
ip -4 route get 198.51.100.20
sysctl net.ipv4.ip_forward
```

在承担转发职责的主机上按需开启相应地址族的转发。以下命令会修改当前网络命名空间的运行时设置。需要重启后保留时，请同时更新主机的 sysctl 配置。

```sh
sudo sysctl -w net.ipv4.ip_forward=1

# 使用 IPv6 时再启用
sudo sysctl -w net.ipv6.conf.all.forwarding=1
```

在后端主机执行 `ip -4 route get 192.0.2.1`，确认出口 IP 可达。若现有路由缺少到出口 IP 的路径，补充该地址或网段的路由即可，保留原默认网关。

如果没有现成的 HTTP 服务，可在**后端主机**上用 Python 3 临时提供一个测试页面。该进程只提供临时目录里的内容。

```sh
demo_dir=$(mktemp -d)
printf '%s\n' 'hello from backend' > "$demo_dir/index.html"
python3 -m http.server 8080 --bind 192.0.2.10 --directory "$demo_dir"
```

在负载均衡器上先执行 `curl --noproxy '*' http://192.0.2.10:8080/`，确认能收到 `hello from backend`。

### 2. 构建程序

在 Linux 上准备 [go.mod](go.mod) 指定的 Go 工具链、GNU Make、支持 BPF 目标的 Clang、`llvm-strip`、Linux UAPI 和 libbpf 头文件。首次构建需要能获取 Go 模块或使用已填充的模块缓存。

运行时需要内核支持 TCX ingress、BPF map 批量读取、LPM trie、可映射数组、环形缓冲区以及路由、校验和与重定向辅助函数。守护进程通过 `BPF_PROG_TEST_RUN` 调用内核程序清理过期连接。进程需要有加载 BPF 程序和挂载网络接口的权限。示例使用 `sudo`。在容器中还要确认进程能看到目标网卡，且运行环境允许相关系统调用。

在仓库根目录执行以下命令。

```sh
go version
clang --print-targets | grep -i bpf
llvm-strip --version
make build
```

`make` 与 `make build` 等效。若源码快照缺少 Git 元数据，构建报 `error obtaining VCS status`，可改用 `GOFLAGS=-buildvcs=false make build`。

### 3. 配置并启动

将以下内容保存为 `xvs.yaml`。本例使用按路由自动选择的出口、默认随机算法和 TCP 健康检查。更多字段见 [xvs.example.yaml](xvs.example.yaml)。

```yaml
interfaces:
  - iface: eth0
    listeners:
      - name: web
        ip: 198.51.100.100
        port: 80
        protocol: tcp
        health: {}
        backends:
          - addr: "192.0.2.10:8080"
```

在仓库根目录校验配置，成功后再启动。

```sh
./bin/xvs --config ./xvs.yaml --check &&
  sudo ./bin/xvs --config ./xvs.yaml
```

守护进程在前台运行。启动成功后会打印 `applied configuration` 和 `xvs started`，记录配置路径及进程 PID。首次加载失败会打印原因并以非零状态退出。

### 4. 验证请求和回包

在**客户端主机**上请求 VIP。直接在负载均衡器本机访问自己的 VIP，流量可能不会经过 `eth0` 的 TCX ingress，无法验证这条转发路径。

```sh
curl --noproxy '*' --max-time 5 http://198.51.100.100/
```

客户端应收到 `hello from backend`。如果路由选出的出口地址是 `192.0.2.1`，后端访问日志中的来源应为该地址。请求和回包都会增加计数，可在负载均衡器上发送 `SIGUSR1` [查看统计](#统计与连接日志)。

## 启动参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--config` | `xvs.yaml` | 启动和重载时使用的同一文件路径。相对路径以进程工作目录为准 |
| `--check` | 关闭 | 只检查 YAML、字段、后端地址及转发规则，成功退出码为 0。无需 BPF 权限，不检查本机网卡、VIP、路由或后端可达性 |
| `--help` | 无 | 显示命令行帮助后退出 |

配置文件只允许一个 YAML 文档。缺失 `interfaces`、空文件、未知字段、重复键和 `null` 都会导致校验失败。请直接省略不用的可选字段，列表里不要留下单独的 `-`。要在没有转发规则的情况下启动，请明确写出 `interfaces: []`。

## 配置重载

编辑启动时指定的文件后，先执行 `--check`，再向正在运行的进程发送 `SIGHUP`。下面以启动日志中的 PID 为 `12345` 为例，请换成实际值。

```sh
./bin/xvs --config ./xvs.yaml --check &&
  sudo kill -HUP 12345
```

- 每次收到信号都从同一路径重新打开文件，支持先写临时文件再原子替换。仅保存文件不会触发重载。
- 重载时重新检查入口网卡是否存在，复用转发参数及回包接口未变的入口。变更的入口先准备新表和程序，全部挂载成功后再释放旧程序。
- 成功时日志中的 `updated_interface_count` 表示本次新挂载或替换的入口数量。失败时记录 `reload failed, keeping previous configuration`，保留现有转发规则。修正文件后可再次发送信号。
- **`interfaces: []` 会卸载所有入口**，守护进程继续等待重载。要恢复规则，请还原配置文件后重新发送 `SIGHUP`。要停止程序，请使用 `SIGTERM` 或 `Ctrl+C`。

使用下文的 [systemd 服务](#使用-systemd-管理进程) 时，执行 `sudo systemctl reload xvs`。信号发送成功只表示已请求重载，请从日志确认应用结果。

## 转发原理

以客户端源端口 `45000`、自动出口地址 `192.0.2.1` 为例。假设源端口可复用，报文在四个位置的地址如下。

| 抓包位置 | 源地址 | 目的地址 |
| --- | --- | --- |
| 请求进入 `eth0` | `198.51.100.20:45000` | `198.51.100.100:80` |
| 请求离开 `eth1` | `192.0.2.1:45000` | `192.0.2.10:8080` |
| 回包进入 `eth1` | `192.0.2.10:8080` | `192.0.2.1:45000` |
| 回包离开 `eth0` | `198.51.100.100:80` | `198.51.100.20:45000` |

入口程序先判断报文是否属于已有连接的回包，再匹配监听。新连接选择后端、确定出口地址和源端口，建立正向与反向索引。后续报文复用映射。程序按转换后的地址查询 Linux 路由，递减 TTL 或 Hop Limit，改写地址、端口和校验和，再通过 `bpf_redirect_neigh` 交给内核邻居子系统转发。

请求和回包都在收包方向处理。回包从原入口进入时由入口程序处理，从其他接口进入时由相应的 TCX 回包程序处理。未命中监听或反向映射的流量继续后续处理。已匹配的报文如果无法分配映射、查询路由或完成改写，可能被丢弃。

### 出口与回程路由

新连接按到所选后端的路由确定源 IP，结果存入连接映射。可用 `ip route get <后端地址>` 检查系统选出的源地址。路由变化不会改写已有映射内的源 IP，原源地址的回包仍须送到当前节点。

守护进程在入口之外的其他非回环网卡上挂载回包程序。新增网卡后应重载配置。

### MTU、ICMP 和分片

TTL 或 Hop Limit 耗尽时，xvs 向发送端返回 Time Exceeded。出口 MTU 不足时，IPv4 设置 DF 的报文收到 Fragmentation Needed，IPv6 报文收到 Packet Too Big。UDP 请求启用 PROXY v2 时，通知中的可用 MTU 会扣除新增的报头。未设置 DF 的普通 IPv4 报文可在 NAT 后拆分发送。目前不对带 IPv4 选项的超长报文重新分片。

路径上的设备也可能返回 ICMP 差错。xvs 依据差错引用的 TCP/UDP 首部查找有效连接，校验双向索引并恢复引用中的地址和端口。这个过程不会新建连接或延长其寿命。未命中的 ICMP 流量交给内核。

- **已分片的流量**需要首片先到，并含完整传输层首部。入口按地址、协议、分片 ID 和收包接口关联后续分片，改写 ID 以减少 NAT 后的冲突。缓存每入口最多 16384 组，保留 15 秒。缺少首片的后续分片交还内核，xvs 不缓存乱序载荷。重载替换程序、重启或切换节点时不会迁移分片缓存。
- **PROXY v2** 要求请求和 TCP 回包完整到达。xvs 不重组这些分片。IPv6 支持 Fragment 首部直接指向 TCP 或 UDP。
- **异常报文**通过每入口 4 MiB 环形缓冲区交给 Go 处理，原始套接字发送需要 `CAP_NET_RAW`。每个入口每秒最多发送 1000 条 ICMP 差错。队列满、限流或发送失败时可能丢失反馈，普通转发继续在内核中运行。用 `SIGUSR1` 检查 `packet exceptions` 和 `failure counters`。

## 配置参考

### 双栈与多后端示例

[xvs.example.yaml](xvs.example.yaml) 在 `eth0` 上配置了九条监听，分别演示九种调度算法。部署时请确认两个 VIP 的流量能到达指定入口，并核对每个后端的实际端口和协议。

| 监听 | VIP 和协议 | 算法 | 健康检查 |
| --- | --- | --- | --- |
| `web` | `198.51.100.100:80` TCP | 加权轮询，权重 200 和 100 | TCP 连接到各后端的 8080 端口 |
| `web-v6` | `[2001:db8:1::100]:443` TCP | Maglev | TCP 连接到后端的 8443 端口 |
| `dns-udp` | `198.51.100.100:53` UDP | 源 IP 哈希 | 向后端 UDP 53 端口发送根域 NS 查询 |
| `dns-tcp` | `198.51.100.100:53` TCP | 轮询 | TCP 连接到后端的 53 端口 |
| `tls` | `198.51.100.100:443` TCP | 随机 | 省略 `health`，关闭主动探测 |
| `mqtt` | `198.51.100.100:1883` TCP | 最少连接，启用监听白名单 | TCP |
| `websocket` | `198.51.100.100:8443` TCP | 加权最少连接 | TCP |
| `udp-service` | `198.51.100.100:9000` UDP | 随机二选一 | 关闭 |
| `rpc` | `[2001:db8:1::100]:50051` TCP | 最短期望延迟 | TCP |

`web` 示例中的业务端口 8080 需要能解析 PROXY v2。若后端只提供普通 HTTP，请移除 `proxy_protocol`。TCP 探测只验证连接能否建立。

```sh
./bin/xvs --config ./xvs.example.yaml --check
```

### 客户端白名单

`whitelist` 只能配置在每个监听下。每项填写单个源 IP 或 CIDR，任意一项匹配即通过。省略时允许所有来源，**显式填写 `[]` 会拒绝本监听的全部客户端**。IPv4 和 IPv6 分别匹配。即使 VIP 和端口相同，TCP 与 UDP 监听的白名单也互相独立。

```yaml
interfaces:
  - iface: eth0
    listeners:
      - ip: 198.51.100.100
        port: 1883
        protocol: tcp
        whitelist: ["198.51.100.20", "198.51.100.21"]
        algorithm: least_connections
        backends:
          - addr: "192.0.2.20:1883"
          - addr: "192.0.2.21:1883"
```

这样只有 `198.51.100.20` 和 `198.51.100.21` 可以访问这个监听。程序使用到达入口时的源 IP，在匹配监听后、查找客户端连接前过滤。若上游已经做过 SNAT，请填写转换后的来源。重载后的规则也检查存量连接的后续请求，拒绝后直接丢包，已有映射按原超时回收。反向回包、未匹配监听的报文和守护进程发起的探测不受此白名单限制。

### 入口字段

顶层必须包含列表 `interfaces`，还可设置 [`conntrack`](#容量与超时)。每个元素代表一张入口网卡，网卡名不可重复。

| 字段 | 取值和默认行为 |
| --- | --- |
| `iface` | 必填。守护进程所在网络命名空间中已存在的网卡名 |
| `listeners` | 监听规则数组，每个入口最多 1024 条 |
| `maglev` | 本入口共用的 `table_size` 和 `hash_seed`，可省略整个对象 |

### 监听字段

| 字段 | 取值和默认行为 |
| --- | --- |
| `ip` | 必填。精确匹配报文目的 IP，无需绑定到本机。IPv6 地址在此处不带方括号 |
| `port` | 必填。1–65535 的整数 |
| `protocol` | 必填。`tcp` 或 `udp`，后端须在目标端口提供同一协议 |
| `algorithm` | [后端选择与权重](#后端选择与权重)中的九种算法，默认 `random` |
| `whitelist` | 可选。[客户端白名单](#客户端白名单)只作用于该监听，省略时允许所有来源 |
| `health` | 可选。本条监听所有同地址族后端使用的[健康检查](#健康检查)策略，省略时不探测 |
| `backends` | 必填。本条监听的后端列表，每项包含 `addr` 和可选的 `weight` |
| `proxy_protocol` | 省略或空字符串表示普通全 NAT，`"v2"` 表示插入 PROXY Protocol v2 报头 |
| `name`、`description` | 可选，标注监听用途，不影响转发 |

### 后端字段

| 字段 | 取值和默认行为 |
| --- | --- |
| `addr` | 必填。格式为 `"192.0.2.10:8080"` 或 `"[2001:db8:2::10]:8443"`，端口范围 1–65535 |
| `weight` | 可选。整数 1–65535，默认 100，用于加权轮询、Maglev、源 IP 哈希、加权最少连接和最短期望延迟 |

同一条监听内不能重复填写同一个端点。不同监听可以使用相同的 `addr`，权重和健康检查分别生效。每条监听最多填写 4096 个端点，每个入口实际参与调度的不同端点合计最多 4096 个。

**每条监听至少需要一个与 VIP 同地址族的后端。** 列表可以同时包含 IPv4 和 IPv6，只有与 VIP 同地址族的端点参与调度和探测。IPv6 使用全局单播或唯一本地地址，不接受带区域标识的地址和 IPv4 映射地址。要同时提供双栈服务，请分别配置 IPv4 和 IPv6 监听。

### 后端选择与权重

算法仅在创建新映射时执行。TCP 长连接上的多次请求、同一 UDP 映射内的数据报都会复用原后端。

| 算法 | 使用权重 | 选择方式 |
| --- | --- | --- |
| `random` | 否 | 等概率随机选择 |
| `round_robin` | 否 | 按稳定的后端 ID 顺序循环，每个监听有独立的计数器 |
| `weighted_round_robin` | 是 | 将每个后端的轮次均匀排入一个周期。权重 100 和 300 对应每四轮分别选中一次和三次 |
| `maglev` | 是 | 按客户端 IP、客户端源端口、监听端口和协议计算流哈希，再查 Maglev 表 |
| `source_ip` | 是 | 仅用客户端 IP 计算哈希并查 Maglev 表。监听和可用后端不变时，同一客户端更换源端口仍会选中同一后端 |
| `least_connections` | 否 | 选择活跃映射数最少的可用后端 |
| `weighted_least_connections` | 是 | 选择“活跃映射数 ÷ 权重”最小的后端 |
| `power_of_two_choices` | 否 | 随机抽取两个不同的可用后端，选择活跃映射数较少的一个。只剩一个时直接选它 |
| `shortest_expected_delay` | 是 | 选择“（活跃映射数 + 1）÷ 权重”最小的后端。权重表示相对处理能力，不测量网络延迟 |

后四种算法按入口、监听、协议和后端独立计数。新映射建立后即计入负载，包括 TCP 握手和 UDP 映射。TCP 双向 FIN 或 RST 后不再计入，关闭保留期内仍占用端口。过期映射在访问或后台清理时扣除。恢复或切换算法时会从连接表重建计数，之后定期校准。并发建连时多个 CPU 可能同时选中同一后端。

最少连接、加权最少连接、最短期望延迟会遍历可用后端，轮换遍历起点以打破平局。大后端池可选择只比较两个候选的 `power_of_two_choices`。

加权轮询先将权重除以最大公约数。约分后总和超过 65536 时，按比例压缩周期，每个可用后端至少分到一轮。计数器按尝试建立映射的次数递增，转发失败也可能消耗轮次。

Maglev 和源 IP 哈希共用入口的 `maglev` 参数。控制面根据后端 IP、端口和协议生成槽位排列，按稳定的后端 ID 排序。只调整端点书写顺序不会改变选择表。权重决定槽位比例，实际连接数还受客户端分布影响。例如大量客户端共用同一源 IP 时，源 IP 哈希可能将流量集中到一台后端。

- `table_size` 默认为 `16381`，可选 `251`、`509`、`1021`、`2039`、`4093`、`8191`、`16381`、`32749`、`65521`、`131071`。后端数超过槽位数时，部分后端无法获得槽位。
- `hash_seed` 默认为 `JLfvgnHc2kaSUFaI`。自定义值必须是标准 Base64 字符串，解码后恰好 12 字节。
- 前五种算法在同一入口中可共享静态选择表，要求未启用健康检查且算法、协议、端点和权重相同。只有一个同地址族后端且未启用检查时直接使用其 ID。

### 健康检查

在监听下写 `health: {}` 即可使用默认参数，省略 `health` 则关闭主动探测。探测协议取自该监听的 `protocol`，目标取自每个后端的 `addr`。例如 TCP 监听端口为 80，两个后端分别为 `192.0.2.10:8080` 和 `192.0.2.11:8081`，守护进程会分别连接 8080 和 8081。

- **TCP** 建连成功后立即关闭连接，不发送应用数据。
- **UDP** 发送一个数据报，超时前收到该后端的非空回复才算成功。只检查是否有回复，不解析业务状态。若服务忽略默认的 `ping`，请配置能触发回复的 `payload`。不会回复的单向服务应省略 `health`。

| 字段 | 行为 |
| --- | --- |
| `payload` | 仅 UDP 使用，默认为 `ping`。支持文本或通过 YAML `!!binary` 编码的 Base64 数据，解码后最多 65507 字节 |
| `interval_ms` | 默认 5000，范围 250–3600000 毫秒 |
| `timeout_ms` | 默认为 1500 和间隔中的较小值，范围 1–60000 毫秒，不能超过间隔 |
| `fall` / `rise` | 连续失败摘除和连续成功恢复的阈值，默认分别为 3 和 2，范围 1–100 |

探测由本机守护进程发起，按系统路由选择源地址，不附带 PROXY v2 报头。示例中的两条 DNS 监听复用同一组地址。UDP 监听发送根域 NS 查询，TCP 监听验证建连，健康状态分别计算。每个进程最多并行 64 个探测，繁忙时实际间隔可能延长。

新启用或重启后的检查从 `pending` 开始，后端暂时参与调度。首次成功后进入 `up`，连续失败达到阈值后变为 `down` 并停止接收新连接，连续成功达到恢复阈值后重新加入。已建立的映射继续指向原后端。**某条监听的候选全部被摘除时，丢弃需要新建映射的报文。** 不会借用其他监听的后端。运行状态保存在本机内存中，配置和绑定保持不变。

后端摘除或恢复时日志会记录 `backend health changed`。发送 `SIGUSR1` 可按 `listener`、`protocol` 和 `endpoint` 查看最近一次探测时间、连续成功或失败次数及错误信息。若出现 `failed to update backend tables`，部分监听可能仍使用上次成功发布的后端集合，守护进程会重试。

### 传递客户端地址

普通全 NAT 下，后端网络连接的对端是负载均衡器的出口地址。业务需要识别原始客户端时，先在后端启用 PROXY Protocol v2 解析，再打开对应监听的 `proxy_protocol`。该功能传递客户端与 VIP 的原始 IP 和端口，不添加 HTTP 请求头。

| 协议 | 后端需要处理的内容 |
| --- | --- |
| TCP | 从握手最后一个 ACK 开始发送二进制报头，确认前可能重传。程序处理序列号、ACK、SACK 和 MSS 调整。TLS 服务需在解析 TLS 握手前读取 PROXY 报头 |
| UDP | 每个请求数据报都带独立报头。IPv4 增加 28 字节，IPv6 增加 52 字节。请求必须完整到达，建议为新增报头预留 MTU |

切换 PROXY 设置后应让客户端重新连接。普通 HTTP、TLS 或 DNS 服务若无法解析该报头，收到额外字节后可能直接拒绝请求。

## 部署与维护

### 使用 Keepalived 管理 VIP

主备两台机器都可以提前运行 xvs，配置相同的监听 VIP。入口网卡必须存在，备机尚未持有 VIP 时也可以启动和重载。出口 IP 由各节点按路由选择。

仅监听 VIP 漂移时，无需重启或重载 xvs。两端的转发规则和已启用的健康检查始终生效。xvs 不判断主备角色，切换后请确认发往 VIP 的流量已转到新主机的指定入口。

连接表只保存在本机。切换后新主机可以处理新连接，原有 TCP 连接可能需要重连。

### 使用 systemd 管理进程

先将示例复制为 `xvs.yaml`，按实际网络编辑并校验。首次安装时将程序和配置复制到以下路径，已有配置请先备份。

```sh
sudo install -D -m 0755 bin/xvs /usr/local/sbin/xvs
sudo install -D -m 0600 xvs.yaml /etc/xvs/xvs.yaml
```

将下列内容保存为 `/etc/systemd/system/xvs.service`。该示例以系统服务的默认用户 root 运行。

```ini
[Unit]
Description=xvs TCP and UDP load balancer
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/sbin/xvs --config /etc/xvs/xvs.yaml
ExecReload=/usr/local/sbin/xvs --config /etc/xvs/xvs.yaml --check
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3s
TimeoutStopSec=45s

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now xvs
sudo systemctl status xvs
sudo journalctl -u xvs -f
```

修改服务文件后，执行 `sudo systemctl daemon-reload` 和 `sudo systemctl restart xvs`。只修改转发规则时，编辑 `/etc/xvs/xvs.yaml`，再执行以下命令。

```sh
sudo systemctl reload xvs
sudo journalctl -u xvs -n 20 --no-pager
```

### 配置重载与连接生命周期

内核 BPF map 保存运行中的连接映射。默认情况下，进程退出后释放映射。设置 `conntrack.pin_path` 可在同一主机、同一网络命名空间内跨进程重启复用映射。旧版按路由选源的映射保持兼容，旧版固定源地址的映射无法复用。流量统计和探测状态仍会重置。

- 在同一进程中更新后端、权重或算法时，若入口、监听和 PROXY 设置不变，仍有效的映射会继续使用原后端。新连接使用新配置。计划下线后端时，应先调整规则，再等旧连接结束。
- 删除监听或更改 PROXY 设置可能影响已有连接。已建立的连接不会自动迁移到另一台后端。
- 重载时，如果入口、监听 IP、监听端口、协议、后端地址和探测参数都未改变，就会沿用该后端的探测状态。仅调整权重不会重置状态。重启进程后，所有启用检查的后端从 `pending` 重新开始。

### 容量与超时

顶层 `conntrack` 对所有入口生效，整个配置块和其中各字段均可省略。时间单位为秒。

| 字段 | 默认值 | 含义 |
| --- | ---: | --- |
| `tcp_capacity` | 524288 | TCP 正向索引容量 |
| `udp_capacity` | 262144 | UDP 正向索引容量 |
| `tcp_syn_timeout_seconds` | 60 | TCP 握手空闲超时 |
| `tcp_timeout_seconds` | 8000 | 已建立 TCP 连接空闲超时 |
| `udp_timeout_seconds` | 60 | UDP 映射空闲超时 |
| `close_timeout_seconds` | 10 | TCP 双向 FIN 或 RST 后的映射保留时间 |
| `gc_interval_seconds` | 5 | 主动扫描和回收过期映射的间隔 |
| `pin_path` | 空 | 可选的 bpffs 独立目录，例如 `/sys/fs/bpf/xvs` |

数值字段均为正整数。连接明细表和反向 NAT 表的容量均为两项容量之和，合计不得超过 2147483647。内核按配置预分配哈希表，部署时应结合可用内存设置。调整容量或固定目录需重启进程，在线修改会拒绝整次重载。超时与扫描间隔可热重载。已有映射保留此前的到期时间，下次有效收发时按新参数刷新。

后台分批读取连接表，内核在回收前重新检查截止时间和正反向索引的连接 ID。扫描期间已续期的映射、已分配给另一条连接的索引会保留。清理和统计共用一个后台任务，不会同时启动多轮扫描。大量短连接可能在下一轮清理前占满表，可结合日志调整容量和扫描周期。

同一出口 IP 访问同一后端 IP、端口和协议时，共享 32768 个源端口。程序优先复用范围内的客户端源端口，冲突时从随机位置继续查找。由于尝试次数有限，连接可能在端口全部耗尽之前就分配失败。每次最多尝试 32 个端口，范围为 32768–65535。**连接表满时拒绝需要分配新条目的映射，保留现有连接。** 表容量不能直接用作并发连接保证。

### 进程重启后复用连接

在独立的可写 bpffs 目录中固定连接表，启动前可用 `findmnt -t bpf` 检查挂载。下面是包含可选固定目录的完整配置示例。

```yaml
conntrack:
  pin_path: /sys/fs/bpf/xvs
interfaces:
  - iface: eth0
    listeners:
      - ip: 198.51.100.100
        port: 80
        protocol: tcp
        backends: [{addr: "192.0.2.10:8080"}]
```

首次启动会固定 `ct_tcp`、`ct_udp`、`ct_entries`、`nat_reverse` 和 `ct_sequence`。再次启动时，`connection maps pinned` 日志中的 `restored=true` 表示已复用这五张表。目录须由一个实例独占。若文件不全，或表类型、大小、容量等不匹配，启动会失败并保留原文件。扩容时请换用新的空目录，旧表需在确认不再使用后自行清理，否则会继续占用内核内存。

固定目录只保存映射。进程退出后 TCX 程序会卸载，重启窗口内转发会中断。网卡索引、监听、出口或 PROXY 设置变更可能使旧连接不可用。机器重启、卸载 bpffs 或切换主机后无法依靠该目录恢复。

### 统计与连接日志

仅在收到 `SIGUSR1` 时打印统计。连接事件、健康状态变更及错误仍即时记录。回包计入原监听所在入口。直接启动时可用 `sudo kill -USR1 12345`，其中 `12345` 换成进程 PID。使用 systemd 时执行以下命令。

```sh
sudo systemctl kill --kill-whom=main --signal=SIGUSR1 xvs
sudo journalctl -u xvs -n 50 --no-pager
```

| 字段 | 计数口径 |
| --- | --- |
| `rx_packets`、`rx_bytes` | 命中监听的请求和命中反向映射的回包，按改写前的报文长度累计 |
| `tx_packets`、`tx_bytes` | 已提交给内核邻居转发的报文，按改写后的长度累计。发送计数增加不代表对端已经收到 |
| `dropped_packets` | 转发程序主动丢弃的报文，不包括网卡或后续链路上的所有丢包 |
| `whitelist_drops` | 因来源未通过白名单而丢弃的请求，已包含在 `dropped_packets` 中 |

| 日志消息 | 关注字段 |
| --- | --- |
| `bpf map usage` | `map`、`used`、`capacity`、`usage_pct`，覆盖共享连接表、反向表和各入口的监听、后端、选择表 |
| `nat port usage` | 按出口 IP、后端 IP 和端口、协议统计已占用端口以及使用率。无占用时查看 `nat port pools` 汇总 |
| `backend load` | 四种动态算法逐监听输出后端及扫描时的活跃映射数 `active` |
| `failure counters` | 累计无后端、连接跟踪失败、路由失败、事件丢失和 NAT 端口分配失败次数 |
| `connection garbage collection` | 最近一次清理完成时间 `completed`、扫描条目数 `scanned` 和实际回收数 `reclaimed` |
| `backend health` | 每个检查目标的状态、最近检查时间和失败原因 |

统计是分批扫描的近似快照。收到 `SIGUSR1` 后，守护进程将统计写入进程日志。计数来自 TCX 处理的报文，可能受 GRO/GSO 影响。更新同一入口时保留计数，移除入口或进程重启后重新计数。未命中规则而继续进入主机协议栈的流量不计入转发统计。

守护进程记录连接创建、TCP 建立、关闭、重置和过期事件。按 `connection_id` 关联同一条连接，结合 `ingress_ifindex`、`address_family`、`protocol`、`client_addr`、`ingress_addr`、`egress_addr` 和 `backend_addr` 查看转换前后的端点。启用 PROXY v2 时还会记录 `proxy_protocol`。事件缓冲区满时转发继续，日志可能缺失。

## 排查问题

| 现象 | 检查方法 |
| --- | --- |
| 配置校验失败 | 执行 `xvs --config <路径> --check`，检查 YAML 缩进、字段名、地址族和端口 |
| 重载后规则未变 | 确认信号发送给正确的 PID，检查启动日志中的配置路径和最近一次重载结果 |
| 启动时报文件不存在 | 核对进程工作目录、文件读权限和 `--config` 路径，推荐使用绝对路径 |
| 找不到入口网卡 | 用 `ip -br link` 核对网卡名。容器内还要核对守护进程看到的网络命名空间 |
| `operation not permitted` 或 BPF 加载失败 | 从日志区分 BPF map、程序加载和 TCX 挂载错误。核对进程权限、内核支持、资源限制和容器策略 |
| 配置已应用但接收计数不增长 | 从独立客户端发起请求。依次检查报文是否到达入口、目标 IP 和端口是否正确、TCP 与 UDP 是否匹配 |
| 接收增加但丢弃也增加 | 检查到后端和客户端的路由、可用源地址、TTL、MTU、SNAT 端口压力及 PROXY 设置 |
| 后端收到了请求，客户端收不到响应 | 在后端检查到实际出口 IP 的路由，在负载均衡器检查回包进入的接口和邻居状态。新增网卡后重载配置 |
| 启用 PROXY v2 后业务失败 | 确认后端在该协议和端口支持二进制 v2 报头，UDP 数据报加头后仍符合 MTU，TCP 客户端已重连 |

可在负载均衡器上执行以下只读检查。`bpftool` 用于确认挂载和 map 状态，业务 VIP 由 TCX 匹配，通常不会出现在 `ss` 的本地监听套接字列表中。

```sh
uname -r
ip -br addr
ip rule show
ip route get 192.0.2.10
ip route get 198.51.100.20
ip neigh show
sudo bpftool link show
sudo bpftool map show
```

转发路径不负责分片重组。IPv4 非首片、IPv6 分片和无法识别的扩展头会继续后续处理。IPv6 最多解析六个受支持的扩展头。若小报文正常而大报文失败，优先检查路径 MTU 和分片。

## 开发与验证

| 路径 | 职责 |
| --- | --- |
| [cmd/main.go](cmd/main.go) | 命令行参数、日志初始化、配置校验和信号注册 |
| [internal/daemon](internal/daemon/) | 配置重载、TCX 挂载、健康检查、事件和统计 |
| [internal/control](internal/control/) | YAML 解析、配置校验、监听索引和后端选择表 |
| [internal/types](internal/types/) | Go 与 BPF 共享的地址、端口和 map 数据布局 |
| [bpf/xvs.c](bpf/xvs.c) | 请求与回包的 TCX ingress 入口 |
| [bpf/packet.h](bpf/packet.h)、[bpf/nat.h](bpf/nat.h) | 报文解析、路由查询、地址转换和校验和更新 |
| [bpf/backend.h](bpf/backend.h)、[bpf/conntrack.h](bpf/conntrack.h) | 后端选择、连接索引、超时和端口分配 |
| [bpf/load.h](bpf/load.h)、[bpf/gc.h](bpf/gc.h)、[bpf/whitelist.h](bpf/whitelist.h) | 动态调度、过期回收和客户端源地址过滤 |
| [bpf/proxy.h](bpf/proxy.h)、[bpf/stats.h](bpf/stats.h) | PROXY v2 处理和每 CPU 计数 |

`make build` 会先执行 `make generate`，通过 `bpf2go` 生成 `internal/daemon/bpf_*.go` 和 `internal/daemon/bpf_*.o`。修改共享结构时，同时核对字段顺序、字节序和对齐。`make clean` 会删除生成文件和二进制，保留 YAML 配置。

```sh
make build
go vet ./...
./bin/xvs --config xvs.example.yaml --check
```

`make test` 可在无 BPF 权限的环境中执行配置、调度表、校验和及分片单元测试。以下两项需要有权限创建网络命名空间并加载 TCX 的 Linux 环境。

| 命令 | 覆盖范围 |
| --- | --- |
| `make test-kernel` | 隔离网卡下运行实际 BPF 程序，验证九种调度、双栈 NAT、端口冲突、TCP 生命周期、GC、分片和 ICMP。需要 iproute2 和 util-linux |
| `make test-network` | 在独立的客户端、负载均衡器和后端网络命名空间中验证 IPv4 分片与双栈 MTU 反馈。另需 Python 3 |

验证转发功能时，请在隔离网络中按快速开始的拓扑分别验证 TCP、UDP、路由选源，再检查在线重载和重启后的行为。评估性能时请记录内核版本、网卡、报文大小、并发连接数、吞吐量、丢包率和延迟分位数。
