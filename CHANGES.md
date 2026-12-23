## 把优先级贯穿整条中继链（01.pcap / 02.pcap 实证）

### 第三轮抓包说了什么

`01.zip` → `01.pcap`（77 MB / 68828 包 / 14.95 s），`02.zip` → `02.pcap`
（65 MB / 63460 包 / 7.05 s）。这次是**内层 TCP**（port 80 多连接下载），
不是 QUIC，正好把问题从协议特例中剥离出来。

| 观测 | 01.pcap | 02.pcap |
|---|---|---|
| 逐秒吞吐 | 前 7 秒 <1.6 Mbps；之后 20 / 59 / 50 / **123 / 89 / 88 / 91 / 108** Mbps | 101 / 71 / 81 / 37 / **100** / 70 / 73 Mbps |
| ICMP RTT | 空闲时 7 次稳定 **164.4–166.6 ms**；有吞吐后 **487 / 492 / 737 / 656 / 640 / 439 ms** | **488 / 714 / 246 / 370 / 503 / 490 ms**，只有抓包结束那次回到 164.7 ms |
| RTT 阶梯 | ≈165 ms 的 1.5 / 3 / 4 / 4.5 倍 | 同上 |
| 数据形状 | 每 ~166 ms 一次脉冲：100 ms 内 3453 / 3687 / 3894 / **5074** 包（5–7 MB），之后静默 60–100 ms | 100 ms 内 4764 包，静默 ~165 ms |
| 零窗口 | 2 | 456（全部集中在 6.367 s 的终止瞬态） |

**决定性证据**：ICMP RTT 的坏值全部出现在批量吞吐起来之后，且精确落在
**≈165 ms（外层载波 RTT）的整数/半整数倍**上。空闲时哪怕隧道没有任何
吞吐，RTT 都是稳定 165 ms —— 所以「链路慢」「BDP 不够」「窗口不够」
都不成立；问题纯粹是**小包排在大包后面，排队延迟以 RTT 为单位叠加**。
吞吐的 ON/OFF 占空比约 40%，若把静默段消掉，瞬时 300+ Mbps 就能变成
持续吞吐，这正是「期望 200 Mbps 却只有 ~100 Mbps」的由来。

### 为什么上一版的双优先级队列仍然不够

上一版把 `Outbound` 拆成 `hi`/`lo` 两条 channel，解决的是**入队之后**
的优先级。但抓包证明排队发生在更前面：**relay processor 自己的本地队列**。

三个 processor（客户端 `tun_to_net` worker、服务端 `tun_to_udp` worker、
两端入站 processor）都用 `recv_many(BATCH_RECV=8)` 一次把 ~256 帧
**拉平**成单一 `Vec`，然后按到达顺序逐帧处理。只要其中一帧是 bulk 帧且
`lo` 通道已满，这一帧的 `send().await` 就把整个 processor 卡住，队列里
排在它后面的所有 ACK / ICMP / 控制帧一起等 —— `Outbound` 的双通道在
这一层完全看不见它们。每卡一次约一个 ACK-clock tick（≈165 ms），于是
RTT 呈 165 ms 阶梯、数据呈「攒一批倒一批」的 ON/OFF。

上一版还留了一个放大项：processor 阻塞时不再读上游 channel，
TUN reader 跟着背压，形成整条链的批同步。

### 本轮改动：优先级 + 非阻塞背压贯穿每一级

* `Outbound::try_send()`：按 `SMALL_FRAME_MAX` 选 `hi`/`lo`，用
  `mpsc::Sender::try_send` **绝不 await**；满返回 `WouldBlock`，关闭返回
  `BrokenPipe`。
* `Transport` 新增 `try_send_buf_hint` / `try_send_buf_to_hint`；
  `TcpClient::try_send_hint_buf` / `TcpHub::try_queue_buf` 先用现有的
  `choose_slot` / `choose_tx` 选子流，再非阻塞入队。原有 await 版保留给
  控制面与 UDP 载波。
* 三个出站/入站 processor 全部改为**稳定分区**：每轮把拉平的队列按
  `SMALL_FRAME_MAX` 分成 small / large 两类，先处理 small 再处理 large，
  两类内部顺序不变 —— 数据永不重排，只有 ACK/ICMP 跳到 bulk 前面。
* 出站 processor 增加 `deferred_small` / `deferred_large`：
  `WouldBlock` 时保留**明文帧**（服务端连 `Route`/`FlowHint` 一起保存，
  避免重复 NAT 改写与分类），1 ms 后重试；`deferred` 在前、新帧在后，
  全局保序。背压轮**不再吞入新帧**，让拥塞正确传导到 TUN reader，
  同时保证 `deferred` 有界。
* `batch.rs` 新增 `BATCH_RETRY_DELAY = 1 ms`（远小于 165 ms RTT，不自旋）。
* `tcp_write_loop` 保持不变：双通道 `biased` 优先、无字节上限、无强制
  yield、全速排空。帧格式、padding、加密、子流调度、`SpinTable`、
  `TCP_NOTSENT_LOWAT`、`chnroute` 模式、UDP 数据面一律未动。

新增 3 个测试，核心是「`lo` 完全填满 512 帧后，bulk 返回 `WouldBlock`
而 40 B 的 ACK 仍能进 `hi`」——上一版实现没有这个保证。
`transport.rs` 现 39 个测试。

**验证**：升级后抓包应看到 ICMP RTT 回到 165 ms 单峰（不再有 3×/4× 阶梯）、
数据脉冲的 165 ms 静默段消失、持续吞吐从 ~100 Mbps 抬到接近瞬时值。

---

## 撤销上一轮节流修复真正的 FIFO 排队（第二轮抓包实证）

### 先认错：上一轮是我引入的回归

上一轮的 `MAX_WRITE_BYTES = 64 KiB` + 每轮 `yield_now()` + `deferred` 队列，
把 writer 限制成「每个调度轮只消化 ~50 帧」。`TCP_CHANNEL_DEPTH = 512` 的
出站通道因此长期接近满，relay processor 每帧都停在 `send().await` 上，直到
攒够一整批被一次性排空——**节流反而制造了更大的蓄水池**。用户实测：整体
下载不超过 100 Mbps，PING 高延迟仍在。已全部撤销：字节上限、deferred、
writer 的 yield、三处 processor 的 `PACE_YIELD_FRAMES` 让出，以及 batch.rs
里的常量。

### 第二轮抓包（`1.pcap`，13.4 s / 38084 包；配置 tcp, subflows=1,
### udp_rotate_every=0, tcp_rotate_every=0, tcp_window_mb=32, padding=8）

| 观测 | 数值 |
|---|---|
| 下行 QUIC 吞吐 | 每秒 **33.9 / 55.4 / 48.9 / 37.1 / 61.6 / 48.7 / 56.7 Mbps**（稳定但不达标） |
| 大脉冲 | **2336 包 / 3.0 MB in 26 ms**、2104 包 / 2.7 MB、1683 包 / 2.1 MB |
| 批内包间隔 | 中位 **0.0038 ms**；>100 ms 的空隙 26 次，最长 270 ms |
| ICMP RTT | 8 次：169.7 / 174.9 / 181.4 / 252.3 / 344.5 / **495.0 / 515.2 / 553.5** ms，呈 **≈170 ms 整数倍阶梯** |

**决定性证据**：把 ICMP reply 时刻与大脉冲时间线对齐，reply 几乎精确落在
脉冲结束处（9.4836 ↔ 9.4795–9.4862；10.1701 ↔ 10.1441–**10.1701**；
11.5040 ↔ 11.5011–11.5153；12.3334 ↔ 12.2118–12.2340）。
**ICMP reply 是被夹在下行批量洪流里、跟着大脉冲一起被交付的。**

### 真因：优先级做错了层次

上一轮在 `tcp_write_loop` **出队之后**做小帧优先，但拥塞发生在**入队之前**：
`mpsc::channel(512)` 是单一 FIFO。当 512 个大帧排着队，一个 QUIC ACK /
ICMP reply 的 `send().await` 只能插到队尾，先等整个 backlog 排空才能被
writer 看见。writer 里的分区再正确也来不及。RTT 的 170 ms 整数倍正是
「排了 N 个批次的队」，且与吞吐正相关（吞吐越高的秒延迟越大）完全吻合。

QUIC 侧同理：ACK 成块到达 → ACK 时钟断续 → PTO 退避 → cwnd 坍缩；
服务端 processor 被 `send().await` 卡住 → 每 RTT 倾倒 3 MB → 又一轮排队。

### 修复：双优先级出站队列（重构 `Outbound`）

* 新增 `struct Outbound { hi, lo }`：`SMALL_FRAME_MAX = 512` 以下（QUIC ACK、
  ICMP、纯 TCP ACK、控制帧；含最大 255 B padding 仍 <355 B）走 `hi`，
  全尺寸隧道帧（~1250 B）走 `lo`。**两条独立 bounded channel，各 512 深**。
* `Outbound::send()` 在**入队时**分类；`choose_tx` / `choose_slot` /
  `queue_buf` / `send_hint_buf` / `queue` / `send_hint` / `send_all` 全部改用
  `Outbound`，`Slots` / `Dialled` / `TcpHub.outbound` / `slot_of` 同步换型。
* `backlog()` 只统计 `lo`，保持 `UNORDERED_SPILL_BACKLOG = 384` 与
  `ORDERED_SPILL_BACKLOG` 的原有语义；`None`（重连中）仍是 `usize::MAX`。
* `tcp_write_loop` 改为收两个 receiver：`biased` select 优先等 `hi`，一轮内
  非阻塞 drain 两条队列，`hi` 帧排在 `lo` 帧之前一次 `write(2)` 写出。
  **无字节上限、无 deferred、无强制 yield**——writer 全速排空，背压交给
  bounded channel；`drain(..)` 保留 Vec 容量且每个 `Buf` 自动回池。
* 两端横幅改为 `TCP ack priority: frames <= 512 B use a separate
  high-priority queue`。

帧格式、padding、加密、子流调度、`SpinTable`、`TCP_NOTSENT_LOWAT`、
`TCP_CHANNEL_DEPTH` 数值、`chnroute` 模式、UDP 数据面全部未动。

新增 3 个测试：真实 socket 验证「先塞满 12 个 bulk、再入队 ACK」时 ACK 是
第 1 帧且 bulk 顺序不变（上一版实现无法通过这个测试）；`Outbound::send`
分类与 `backlog` 只计 `lo`；阈值上下界不会误分类。`transport.rs` 现 35 个测试。

**验证**：升级后抓包应看到 ICMP RTT 回到稳定 ~170 ms 单峰、无 495–553 ms
阶梯；下行不再出现 2000+ 包 / 3 MB 脉冲；整体吞吐应回到 100 Mbps 以上且
QUIC 不再跌到 0。

---

## 重构数据面 ACK 时钟：小帧优先 + 协作让出（新抓包 1.pcap 实证）

### 上一版为何不够

quickack 持续刷新确实生效了：新抓包里 38 次 ICMP echo 的 RTT **全部落在
160.8–168.6 ms**（中位 162.8 ms），只有一个 237.6 ms 的离群点，没有
500–600 ms 尖峰。外层载波无重传、无零窗口、无 HOL 排队。但 QUIC 仍然跌到
几乎 0 Mbps。所以 delayed ACK 不是这次的主因，必须换一层看。

### 新抓包（`1.pcap`，37.8 s，TUN 内侧，29556 包）

按秒统计下行 QUIC（443 → 50584）与上行 ACK：

```
 4 秒 17.65 Mbps →  5 秒 0 Mbps →  6 秒 1.10 Mbps
 8 秒  8.76 Mbps →  9 秒 0 Mbps → 10 秒 5.20 Mbps
25 秒 18.01 Mbps → 21/31 秒 0 Mbps ...
```

更精确的包间隔与突发结构：

| 观测 | 数值 |
|---|---|
| 下行数据 → ACK 比 | 26610 : 2824 ≈ 9.4 : 1（QUIC ACK 频率正常） |
| 完全停摆次数（>400 ms） | 16 次，0.41 / 0.43 / 0.45 / 0.57 / 0.81 / 0.88 / 0.90 / 1.29 / 1.32 / 1.35 / 1.78 s |
| 停摆后 200 ms 内 | 最多 **1731 包 / 2.2 MB** 一次性倾泻 |
| 批内包间隔 | 中位 **0.004 ms**（背靠背） |
| 典型批大小 | **54 包 ≈ 68 KiB**（对应 64 KiB 写入粒度） |
| 上行 ACK 的停摆时刻 | 与下行停摆**逐一精确同步**（1.921/4.682/6.236/10.230/22.618/…） |

**形状判定**：0.4 → 0.8 → 1.3 → 1.8 s 是 2^k × 200 ms 的 PTO 指数退避；
每次退避结束后把 1.5–2.2 MB 陈旧数据作为一整块倒出来。ICMP 全程畅通说明
载波没堵，被破坏的是 **QUIC 的 ACK 时钟**：数据以「68 KiB 突发 + 长静默」
交付，ACK 也随之成块，ON 段只有 200 ms ≈ 1.2 RTT，OFF 段超过 PTO，
于是 cwnd 坍缩、退避、再突发，形成自激振荡。

### 代码里的三个成因

1. **出站无优先级**：`tcp_write_loop` 把 `recv_many(64)` 拿到的帧按到达顺序
   全部 `append_frame` 进一个 `out`，一次 `write_all`。一个 QUIC ACK（~100 B）
   若排在 64 个大帧（~85 KiB）之后，必须等整块写完才能上线。TCP 是字节流，
   append 顺序就是上线顺序，内核不会替我们重排。
2. **批次无字节上限**：85 KiB 一次灌入内核发送队列，一个子流独占整个
   ACK-clock tick。
3. **processor 无协作让出**：`recv_many(BATCH_RECV=8)` 一次可拉平 8×32=256
   帧；TUN fd / carrier channel 立即可用时，这 256 次 await 全部立即 ready，
   任务**不交还 runtime worker**，keepalive、ACK 发送、carrier reader 一起饿死
   到这批结束。这正是「大块倾泻 + 长静默」的调度器级解释。

### 重构（不动载波类型、帧格式、加密、子流调度、UDP 数据面）

* `transport.rs::tcp_write_loop` 改为**稳定分区 + 小帧优先**：
  `SMALL_FRAME_MAX = 512`（ACK/ICMP/纯 ACK/控制帧，含最大 255 B padding 仍
  ≤355 B；数据帧 ≥1300 B），每轮先 append 全部小帧、再 append 大帧，两类
  内部顺序不变。ACK 永远在本轮最前，且**两个类在同一轮一起写出**——若只要
  有小帧就只写小帧，在 1:10 的稳定 ACK 流下会让大帧饥饿。
* 新增 `MAX_WRITE_BYTES = 64 KiB`：超出部分的大帧放进 `deferred`，下一轮
  **老帧在前、新帧在后**，保证 bulk 全局有序；小帧不受该上限约束。
* `batch.rs` 新增 `PACE_YIELD_FRAMES = BATCH_MAX`；客户端 `net_to_tun`、
  服务端 `udp_to_tun` / `tun_to_udp` 的 processor 每处理一批就
  `tokio::task::yield_now()`，消除 runtime 饥饿，稀疏流量零额外延迟。
* 每轮写完 `yield_now()`，让 reader / keepalive / 其它子流 writer 有机会跑。
* 两端横幅新增 `TCP ack priority`，便于确认生效。

新增 2 个测试：真实 socket 驱动 `tcp_write_loop`，验证 40 B 的 ACK 越过
12 个 1200 B 大帧且大帧顺序完全不变；以及让出粒度与批量常量的绑定。
`transport.rs` 现 35 个测试。

**验证**：升级后抓包应看到下行包间隔不再呈「0.004 ms 背靠背 + 秒级空档」，
停摆 >400 ms 的次数降到接近 0，每秒吞吐曲线不再出现整秒 0 Mbps。

---

## 彻底修复 QUIC 跌速与不饱和时的 500–600 ms 延迟尖峰：delayed ACK

### 抓包证据（不再靠推测）

解析工作区里两份外层 TCP 抓包（`pcap/`、`pcap2/`，均为端口 6543 的载波连接），
按「数据段 → 首个覆盖它的反向 ACK」统计，得到**双峰**分布：

| 抓包 | 样本 | ~0 ms（立即 ACK） | 150–200 ms（delayed ACK 超时） | 中位 | 最大 |
|---|---|---|---|---|---|
| pcap1 | 276 | 145 | 118（其中 92 落在 150–175 ms） | 10.6 ms | 213.1 ms |
| pcap2 | 38 | 15 | 22（其中 18 落在 150–175 ms） | 164.8 ms | 217.9 ms |

同时段间隔也呈规律：pcap1 反复出现 143.9 / 148.2 / 148.7 / 149.3 ms，
pcap2 反复出现 164.8 / 165.0 / 165.2 / 165.3 / 165.5 ms，
以及 673 / 800 / 842 / 850 / 1035 / 1326 / 1562 ms（≈ 5–9 倍基础间隔）。
全程 **无重传、无零窗口**：不是丢包，是 ACK 被拖住了。

### 根因

`net.rs` 在 `tune_tcp_linux()`（仅连接建立时执行一次）设了
`TCP_QUICKACK=1`，源码注释自己也写了「Linux clears this after the next ACK,
so it is a one-shot hint」。Linux 的 quickack 是**有限次数的模式**（约十几个
立即 ACK 的额度），额度耗尽后 `pingpong` 回到 1，socket 退回 delayed ACK
（最多 ~200 ms 等第二个段或可捎带的数据）。

隧道内稀疏小包（ICMP echo、QUIC 的 ACK-only 包、DNS）没有可捎带的数据，
于是每个包都可能吃满这个超时；两个方向叠加就是用户观测到的
**500–600 ms 尖峰**，且因为额度是「若干个 ACK」一批一批发放，
表现为「间隔若干个 ICMP 包出现一次」。饱和时数据连续，ACK 能凑对/捎带，
反而不明显——与「流量不饱和时也出现」完全吻合。

对 QUIC 更致命：RTT 样本在 ~0 和 ~165 ms 两个制度间跳变，RTTvar 被抬高，
RFC 9002 的 PTO 估算失真、loss detection 把按序到达误判为丢失，
cwnd 坍缩并进入指数退避（pcap2 的 800→1562 ms 发包间隔正是这个形状），
于是出现跌到几百 kbps / 0 且难以自愈。

### 修正

* `net.rs` 新增 `pub fn refresh_tcp_quickack(fd)`，`tune_tcp_linux` 复用它；
  失败仅 debug 日志，保持 advisory 语义。
* `transport.rs` 在 `SharedRead::poll_read` **进入时**（内核决定 ACK 时机之前）
  与**读到数据后**（补充额度）各刷新一次。两端都用 `SharedRead`，因此
  去程与回程同时覆盖；`TCP_QUICKACK` 作用于整个 socket，与读写半无关。
  每读一次 `setsockopt` 约 1 µs，相对所消除的 165 ms 可忽略。
* 两端横幅新增 `TCP quickack : renewed per inbound read`，便于确认生效。
* 帧格式、padding、子流调度、`SpinTable`、`TCP_NOTSENT_LOWAT`、
  `chnroute` 模式、UDP 数据面全部未动。

新增 2 个测试：`SharedRead` 连续 4 次稀疏读取仍字节无损（刷新不扰动流），
以及无效 fd 上刷新不 panic（advisory）。`transport.rs` 现 33 个测试。

**验证**：升级后抓包应看到「数据 → ACK」全部落在 ~0 ms 一档，150–200 ms
那一档消失；隧道内 ping 的 500–600 ms 尖峰与 QUIC 跌速随之消失。

---

## 修复 QUIC 偶发跌至 ~2 Mbit/s / 0：上轮点名的两条可疑路径（确认为同一条链）

上轮留了两条待查路径：①入站 `shard % workers` 跨 worker 交错；②服务端
live 列表顺序与客户端 slot 索引不严格一致。逐包追下来，**二者是同一条因果链的
两端**，且都真实存在：

```
Learned.peers 顺序漂移
  → live_peers 保持历史顺序、choose_tx 缓存的是该列表的下标
  → 同一条 QUIC 流的回程包静默换到另一条子流
  → 客户端入站 shard（子流索引）改变 → shard % workers 落到另一个 worker
  → 两个 worker 并发写同一 TUN fd，一批的尾部与另一批的头部互换
  → QUIC 判丢包、cwnd 坍缩、PTO 退避 → 偶发 2 Mbit/s / 0
```

### 根因 A：`live_peers` 返回的是不稳定顺序，`choose_tx` 缓存其下标

`Learned::learn()` 在重连后 `push` 新 endpoint；`unlearn()` 用 `retain`
删除死 endpoint；表满时 `remove(0)` + `push`，**整体前移一位**。
`live_peers()` 原本只是 `filter().collect()`，完整保留这个漂移的顺序。
而 `choose_tx` 把 `pick_subflow` 得到的 **idx（live 列表位置）** 缓存一整个
epoch，缓存键只折入 `live.len()`：

* 顺序变了但长度不变（一条死、一条新，或表满轮换）→ **缓存不失效**，
  `live[idx]` 已是另一个 endpoint；
* 于是已建立的 QUIC 流突然换子流，旧子流上排队的包与新子流的包交错。
这正是「偶发」的来源：只在发生子流重连/漂移时触发，稳态完全正常，
关标签页新建 connection 后又能恢复。

**修正**
* `live_peers()` 结果 **排序 + 去重**，下标成为稳定身份；`Learned::lookup`
  返回的 `peers` 同样规范化，与发送侧一致。
* 新增 `live_fingerprint()`（排序后的完整 endpoint 集合 FNV），折入
  `choose_tx` 的缓存键替代仅 `live.len()`。集合**任何**变化都强制每流
  重新决策一次，随后绑定继续保持；原有的 `idx >= live.len()` 检查保留作后盾。
* `preferred` 现在从规范化列表取，与 `live` 下标体系对齐。

### 根因 B：入站按 `shard % workers` 分派，多 worker 并发写同一 TUN

TCP 载波下，多条子流各自的 `tcp_read_loop` 并发 `send(batch)` 到同一个
inbound channel，所以 channel 顺序本就是**子流间的交错**，不是某条内层连接
的顺序。再按 `shard % workers` 分给多个 processor，等于让多个 task 并发写
同一个 TUN fd：只要 shard 漂移（根因 A），一批的尾与另一批的头就会换位。
即使 A 修好，子流死亡必须换连接时仍会产生一次这样的交错。

**修正（重构）**：`net_to_tun()` 对 TCP 载波把 `slots` 固定为 **1**，入站
按到达顺序串行解密 + 写 TUN，从结构上消除整类跨 worker 交错。UDP 载波
完全不动（`recv()` 天然全序，shard 分派是纯收益）；出站 TUN→net 仍用全部
`workers` 做加密。单核 AEAD 在 x64 上数 Gbit/s，在已讨论的 ARM 小核上也
远高于该硬件的隧道上限，所以这不是吞吐换稳定性。

顺序保证现在由两条独立、都不依赖「子流永不变化」的性质构成：
**发送侧**同一内层流稳定落在一条子流（钉住 + 规范化 live 集合）；
**接收侧**写 TUN 顺序 == 到达顺序（单写入者）。

### 未改动

`DEFAULT_UNORDERED_ROTATE = 0`、`DEFAULT_ORDERED_ROTATE = 256`、
对称 `classify()`、`SpinTable` 精确 per-flow 结构、spill 384/512、
`TCP_NOTSENT_LOWAT`、`VERIFIED_STALLED_FRAME_TIMEOUT = 15s`、
帧格式、padding、加密、`chnroute` 模式，一律不动。

新增 2 个回归测试：live 集合顺序规范化且「长度不变内容变」指纹必变；
指纹变化确实使缓存绑定失效（模拟一次重连前后同一 flow 的决策）。
`transport.rs` 现 31 个测试。

### 边界

外层仍是 TCP 载波：真实丢包的队头阻塞、BBRv1 每 ~10 秒 `PROBE_RTT`
不受调度器控制。本轮消除的是**最后一处我们自己制造的、只在重连/漂移时
发作的额外乱序**——它与「偶发」「同链路 TCP 模式流畅」「关标签页恢复」
三个观察全部吻合。

## 重构：QUIC 视频偶发跌速/归零（与 TCP 模式对比后的定位与修正）

关键对照实验：**同一源地址的视频流，走内层 TCP 非常流畅，任意拖动进度条都能
快速缓冲；走 QUIC 仍偶发跌速、低速甚至 0**。链路、窗口、BBR、CPU 全部相同，
所以差异只能来自我们对 `ordered=false`（内层 UDP/QUIC）这一路的调度，而不是
链路或算力。

### 根因 1：QUIC 仍在每 64 包轮转，内层 TCP 已钉住

`DEFAULT_ORDERED_ROTATE = 256`（且用户按建议配了 `tcp_rotate_every: 0`）
→ TCP 模式零乱序；`DEFAULT_UNORDERED_ROTATE = 64` → QUIC 每 64 包换子流。
每条子流 cwnd/RTT/重传队列独立，所以**段边界必然是一次批量重排**：
64 帧 ~90 KB ≈ 4.7 ms @150 Mbps，前一整段可能落后于后一整段到达。
QUIC（RFC 9002，packet threshold 3 + time threshold）把这判为丢失 →
cwnd 坍缩 + PTO 指数退避 → 跌到几 Mbps 或 0。关标签页新建 connection
才重置 cwnd，与"换视频无效、关标签页才好"一致。

轮转当初是为 4 MiB 窗口下 ~60 Mbps 的单窗口天花板引入的；**窗口升到
32 MiB 后该天花板早已消失，收益归零，代价（边界乱序）却一直保留**。

**修正**：`DEFAULT_UNORDERED_ROTATE: 64 → 0`，QUIC 与内层 TCP 一样钉住，
零乱序。`pick_subflow` 无序分支在 `spin == 0` 时不再看 backlog/spill：
迁移一条数据报流必然把旧子流上已排队的包重排，只在子流**死亡**时才动。
新增 `RECOMMENDED_UNORDERED_ROTATE = 64` 保留 opt-in（仅当单子流
`window / RTT` 真的是瓶颈时设 `udp_rotate_every`），原轮转行为与测试继续保留。

多子流聚合能力不丢：不同 QUIC 连接仍按内层五元组 hash 分散到不同子流，
`--subflows` 对并发连接（多标签页、多域名、下载+视频）照旧叠加。

### 根因 2：`classify()` 是方向相关哈希，QUIC 的 ACK 被当成另一条流

hash 覆盖 `src ++ dst ++ proto ++ srcport ++ dstport`，正反方向 5 元组
完全不同 → QUIC 的 ACK（反方向）与它确认的数据落在不同子流。若 ACK 那条
子流正在重传，ACK 被延迟，QUIC 会把**已送达**的包判为丢失，RTT/PTO 采样
被系统性抬高。内层 TCP 对 ACK 延迟有 RACK/TLP/SACK 兜底，所以同样的问题
在 TCP 模式下表现不出来——这正好解释了对比实验的差异。

**修正（重构）**：`classify()` 把端点对规范化（地址、端口各自排序后吸收），
正反方向得到同一 hash。于是 ACK 与数据共享子流选择，服务端
`Learned::lookup` 的 preferred 也双向一致。IPv4/IPv6 两条分支都改，
fallback 不变；并验证规范化**不会**把不同端口对的连接合并。

### 配套

* 钉住（`every == 0`）时跳过每包 `SpinTable::next()`，省掉一次分片锁与
  HashMap 查找；epoch 本就恒定，计数无意义。
* 两端启动横幅不再把 `udp_rotate_every: 0` 报成 warn，改为中性说明
  `PINNED to one subflow (zero reordering, ceiling = window/RTT)`。
* `tcp_rotate_every` 一动不动，用户现有配置继续生效。

### 未改动

`DEFAULT_ORDERED_ROTATE = 256`、spill 阈值 384/512、`TCP_NOTSENT_LOWAT`、
`VERIFIED_STALLED_FRAME_TIMEOUT = 15s`、`SpinTable` 精确 per-flow 结构、
帧格式、padding、加密、UDP 数据面、chnroute 模式，一律不动。

新增 2 个回归测试：正反方向 hash 相同且不同连接不被合并；默认钉住下
backlogs 逐包抖动 512 次也不迁移。`transport.rs` 现 29 个测试。

### 边界

外层仍是 TCP 载波，真实丢包的队头阻塞与 BBRv1 每 ~10 秒的 `PROBE_RTT`
不受调度器控制。本轮消除的是**我们自己造成的、只作用于 QUIC 路径**的
两类额外丢包判据。若仍偶发，下一条可疑路径是入站 `shard % workers`
在段边界跨 worker 的交错，以及服务端 `live` 列表顺序与客户端 slot 索引
不严格一致；这两项需要动入站分派，待实测确认后再改。

## 修复 QUIC 视频流仍会坍缩到 ~5 Mbit/s / 0（调度器状态串味 + 非原子决策）

现象：epoch 级绑定、spill 阈值、零拷贝批量 I/O 都做完之后，QUIC 视频仍会
偶发跌到 5 Mbit/s 甚至 0；换视频无效、关标签页才恢复。说明污染仍是
**按内层 flow 绑定、且不会自愈**。

### 根因 1：`SpinTable` 按 `flow_hash % 64` 共享原子槽

`classify()` 用 FNV-1a，**低位对相关五元组分布很差**——浏览器同时开多条
HTTP/3 连接时是同一客户端 IP、相邻源端口，低 6 位高度相关。于是几十条流
撞进 64 个 slot 里的少数几个，且三个数组（`slots` / `epochs` / `binds`）
**全部共享**：

* 碰撞流共用 counter → 每条流的 epoch 前进速度是所有碰撞流之和 → 名义
  "每 64 包换段"实际远快于此，退化成高频打散；
* 碰撞流共用缓存键（只有 epoch，没有 flow_hash）→ 流 B 读到流 A 的子流
  选择，且每次 `epochs[i].store()` / `binds[i].store(0)` 都把对方的绑定清掉
  → 段内反复重决策 → 持续乱序 → QUIC 判丢包、PTO 指数退避 → 吞吐趋零。

关标签页销毁 QUIC connection，新连接换源端口 → 新 hash → 逃出碰撞，正好
对上症状。

### 根因 2：check-reset-decide 不是原子操作

原实现是两个独立原子步骤：先 `epochs[i].store(epoch); binds[i].store(0)`，
再读 `binds[i]` / `compare_exchange`。多个 worker 并发处理**同一条**连接时，
一个包会清掉另一个刚装好的绑定，两者各自跑 `pick_subflow`（依赖瞬时
backlogs）→ 同一段内换了子流。

### 修正

* `SpinTable` 改为 **64 分片 `Mutex<HashMap<u32, FlowSpin>>`，按完整
  `flow_hash` 精确索引**；`shard_index` 先混合高位再取模，只影响锁竞争、
  不影响正确性。碰撞不再泄露任何状态。
* 整个 check-reset-decide 在**一个短临界区**内完成，天然对同流并发原子。
  每分片上限 1024 条，LRU 淘汰，防止长跑客户端无限增长。
* `pub API`（`next` / `binding_or_compute` / `rebind`）签名不变，调用点零改动。

### 配套：放宽已验证连接的半帧超时

新增 `VERIFIED_STALLED_FRAME_TIMEOUT = 15s`，已验证连接持半帧时用；探测仍用
`STALLED_FRAME_TIMEOUT = 3s` / `FIRST_FRAME_TIMEOUT = 10s`，反探测不变。
理由：外层 TCP 丢包重传时半帧可能滞留数秒，3 秒就 RST 会把一次可恢复的
丢包升级成整条子流断开 + 全部绑定该子流的流同时重决策——正是在丢包之上
再叠一轮大范围乱序，把短暂抖动放大成长时间坍缩。

### 未改动

`DEFAULT_UNORDERED_ROTATE = 64`、`DEFAULT_ORDERED_ROTATE = 256`、
`UNORDERED_SPILL_BACKLOG = 384`、`TCP_CHANNEL_DEPTH = 512`、
`TCP_NOTSENT_LOWAT = 64 KiB`、帧格式、padding、UDP 数据面，一律不动。

新增 2 个回归测试：同分片的两条流 counter/binding 互不干扰；8 线程并发
对同一 flow 调用时 `compute` 只跑一次。另修正此前 `#[test]` 属性错位
（`rotation_epoch_zero_never_rotates` 未被注册、另一函数重复 `#[test]`）。
`transport.rs` 现 27 个测试。

边界不变：外层仍是 TCP 载波，真实丢包的队头阻塞与 BBRv1 每 ~10 秒的
`PROBE_RTT` 不属于调度器可修范围。

## subflows 配置形同虚设：ordered 永久钉住 + accept 串行化（本轮修复）

现象：配 `subflows=2` 不但没提速，反而比 `subflows=1` 慢很多。

两条独立原因叠加：

1. **ordered 流永久钉死在 1 条子流**：`DEFAULT_ORDERED_ROTATE = 0` 时 `rotation_epoch()`
   恒为 0， SpinTable 绑定永不重算；TCP-in-TCP（内层是字节流、ordered=true）因此
   永远只走 1 条子流，另外 N-1 条连接只跑 keepalive。且 `pick_subflow` 的 ordered
   分支完全忽略 `spin`，即使配了 `tcp_rotate_every>0` 也不按 epoch 轮转。
   => 默认改 `DEFAULT_ORDERED_ROTATE = 256`：一“段”256 包固定同一子流（段内严格有序、
      不会触发内层 TCP 乱序重传），跨段轮到下一子流，N 条子流窗口真正叠加。
      `pick_subflow` ordered 分支：spin==0 仍严格钉住（opt-out 语义不变）；spin!=0
      时按 (hash^epoch)%n 落点，段长由调用方 epoch 保证。
2. **服务端 accept 循环串行注册**：每条新连接 inline 做 setsockopt + dup + 通道注册，
   而客户端是并发 dial 全部 N 条——后一条连接的握手要等前一条注册完才开始。
   N=2 时这部分开销超过聚合收益，所以更慢。=> accept 后 spawn 子任务完成
   tune+register，accept 循环立刻回到监听。

可观测性：客户端启动日志打印 unordered/ordered 各自的 run 长度（0=钉住）；
服务端 accept 打印当前 live 子流数。便于一眼判断 N 条连接是否真的都承载流量。

新增 3 个测试：ordered 跨 4096 包走满全部子流、段内 256 包不换子流、
rotate=0 仍严格钉住且只在子流死亡时迁移一次。

边界：外层仍是 TCP 载波，真实丢包的队头阻塞无法由调度器消除；
单条超大流聚合上限 ≈ N × 单子流 window/RTT，需要两端 subflows 与
tcp_rotate_every 配置一致才生效。

# ShadowVPN 0.7.0 — 可选 TCP 载波 + 可关闭加密

基于上游 `madeye/shadowvpn`（UDP PSK 用户态 VPN，shadowsocks AEAD UDP 线格式）改造。

## 本轮：修复「抖动后永久锁死在 20 Mbps，只有关标签页才恢复」

### 症状

某条 QUIC 视频流因网络抖动跌到接近 0 后，**同标签页内改播其它视频仍只有
~20 Mbps**；必须**关闭标签页、重新打开、重新加载**才恢复到 100 Mbps 以上。
X64 硬件，链路与带宽正常。

### 关键线索：为什么「换视频」无效而「换标签页」有效

HTTP/3 对同一 origin 在**一个标签页内复用一条 QUIC connection**，换视频只是
在这条 connection 上开新的 stream。QUIC 的 cwnd / loss detection / RTT 估计
全是 **connection 级**，不是 stream 级；内层 5 元组（源端口）不变，我们隧道
里的 `flow_hash` 也就不变。关标签页会销毁 connection，重开时浏览器用**新
UDP 源端口** → 新 5 元组 → 新 hash → 绕开被污染的路径，所以能恢复。

也就是说：**被污染的状态是按内层 flow 绑定的，而且不会自愈。**

### 根因一（决定性）：spill 是逐包、无记忆的决策

`choose_tx` / `choose_slot` 每包都调用 `pick_subflow`，而无序分支在
`backlogs[target] > UNORDERED_SPILL_BACKLOG` 时走
`min_by_key(backlogs)` 选「当前最空闲」：

```
抖动 → 某条子流队列上升 → 每包都判定 stalled
     → 几条子流 backlog 交替变化 → 每包选到不同子流
     → 同一 QUIC flow 被持续打散 → 持续乱序
     → QUIC 持续判丢包 → cwnd 砍半后永远爬不回来（乱序没停过）
```

两个加重因素：

* `UNORDERED_SPILL_BACKLOG = 64`，而 `TCP_CHANNEL_DEPTH = 512`。高吞吐下
  健康 writer 轻易就排队几十到几百帧，**阈值几乎每包都被触发**，等于把
  「本地队列瞬时深度」误当成「链路故障」。
* 服务端 `Learned` 的 `peers` 是历史列表，连接断开/重连后**不删除旧
  endpoint**。于是 `n` 漂移、`flow % n` 变化，包还可能被投给已死的 slot。

这形成迟滞：cwnd 低 → 我们写入的数据少 → 外层 TCP 更多处于 app-limited
→ BBR 的 `BtlBw` 估计长期偏低 → 更慢。只有新 QUIC connection 的初始
burst 能打破它。

### 修正

| 项 | 旧 | 新 |
| --- | --- | --- |
| 选子流 | 每包调用 `pick_subflow` | **每个 rotation epoch 决策一次**，段内 64 包全部复用（`SpinTable::binding_or_compute`，CAS 定胜负） |
| 段内子流死亡 | 每包重选、反复横跳 | `rebind()` **一次**，其余包沿用新绑定 |
| spill 阈值 | 64 / 512（12.5%） | **384 / 512（75%）**，只有接近饱和才算 stall |
| 服务端候选 peer | 历史 `Learned.peers`（含死连接） | `live_peers()` 按 `outbound` 活跃表过滤；live 集合变化折进 epoch，强制重决策一次 |
| 控制面 `preferred` 已死 | 直接丢包 | 退化到任一活跃 endpoint |

`pick_subflow` 本身保持纯函数、签名不变，所有旧测试不受影响。同 slot 的
不同 flow 共享 counter 与绑定（原本就共享 counter），比互相踢导致每包重选
要好得多。

### 为什么这次能自愈

段内严格一条子流 → 一个 shard → 一个 worker 写入 TUN → **零乱序**。
QUIC 在 ACK 到达时按正常拥塞避免增长 cwnd，不再被持续误判为丢包；
外层 TCP 也不再长期 app-limited。抖动结束后速率能自己爬回来，不需要
销毁 connection。

### 边界（必须说实话）

* 外层仍是 TCP：丢段必重传、其后数据必须等待，seek 时旧 range 数据不能
  丢弃。真实丢包路径上 HOL 仍在，这是载波性质。上游 `madeye/shadowvpn`
  本身是 UDP 载波，`udp-over-tcp` 也只保证 datagram framing、不改变 HOL；
  要彻底消除只能换 UDP 载波。
* BBRv1 约每 10 秒的 `PROBE_RTT` 仍会造成短促下探，不是本代码。
* 若 `ss -ti` 显示不是 `bbr`、或 qdisc 不是 `fq`，cwnd 恢复仍会慢。

### 测试

新增 4 个：`spin_table_binding_is_decided_once_per_epoch`、
`binding_survives_backlog_flapping_within_a_run`（核心回归：backlog 在阈值
上下逐包抖动时整段不换子流）、`rebind_holds_after_a_subflow_dies`、
`live_peers_drops_dead_endpoints`。`transport.rs` 共 22 个测试。

本环境无 Rust 工具链，**未做真实编译验证**；已完成全量括号配平、
`live_peers` 闭包签名、`binding_or_compute` 的 `FnOnce` 生命周期、
`choose_tx` / `choose_slot` 的 idx 边界与 `Buf` 生命周期核对。

---

## 本轮：单流聚合全部子流 + 出站零拷贝（冲刺 200 Mbps）

### 症状

X64 硬件，链路与带宽无问题。首次打开 QUIC 视频流仅 **~60 Mbps**；拖动进度条
后暴跌到 **~14 Mbps**。期望持续 ≥200 Mbps。

### 根因一（数量级原因）：单条 QUIC 流只用了 1 条 TCP 子流

上一轮为消除乱序把 `DEFAULT_UNORDERED_ROTATE` 设为 **0（严格钉住）**，并
把 `Learned::lookup` 的 `preferred = peers[flow % n]` 与 `pick_subflow` 的
`(hash ^ spin) % n`（spin=0）对齐。结果：

```
一条 QUIC 5 元组 → 恒定 hash → 恒定 1 条子流（上下行都是）
其余 N-1 条连接只有 keepalive，全程空闲
单流上限 = 一条 TCP 连接的 window / RTT
```

**60 Mbps x 4 子流 ≈ 240 Mbps**，与 200 目标精确吻合——这也解释了为什么
此前「加子流没有叠加收益」。而 pinning 本身只是把乱序换成了单窗口天花板。

**修正**：`DEFAULT_UNORDERED_ROTATE` 0 → **64**（大段轮转）。
段内 64 帧走同一子流 → 同一 shard → 同一 worker → **严格有序**；段边界才
换子流，所有 N 条同时在飞，窗口相加。64 x 1400 B ≈ 90 KB ≈ 4.7 ms
@150 Mbps，是「每 64 包一次批量重排」而不是旧版「每 4 包一次持续重排」；
QUIC（RFC 9002，packet threshold 3 + time threshold）把前者当正常乱序，
只把后者当持续丢包。`0` 保留为严格钉住的一键回退，<16 会 warn。

### 根因二：下载方向每包一次堆分配 + 两次 memcpy

出站链路（服务端 TUN→carrier、客户端 TUN→net）仍是
`mpsc::Sender<Vec<u8>>`，三处调用点都 `wire.to_vec()`：

| 位置 | 旧 | 新 |
| --- | --- | --- |
| 出站通道元素 | `Vec<u8>` | **`Buf`**（池化，移动，零分配零拷贝）|
| `Hub::queue` / `TcpClient::send_hint` | `wire.to_vec()` | `queue_buf` / `send_hint_buf` 直接 `tx.send(Buf)` |
| 控制面 `&[u8]` | — | `TcpHub` / `TcpClient` 各持一个 `BufPool`，一次池化拷贝 |
| `tcp_write_loop` | `recv()` + `try_recv()` 逐包 | **`recv_many()` 一次 await 取 64 帧**，一次 `write_all` |
| `send_all`（keepalive）| 每子流 `to_vec()` | 每子流一个池化 `Buf` |

`encrypt_into` / `wrap_into` 本来就返回 `Buf`，现在它一路移动到
`append_frame` 才被读取，drop 时归还原池。**下载方向每包从「1 次堆分配 +
3 次 memcpy」降到「0 次分配 + 1 次必要的帧拼接拷贝」**。

控制消息路径（`send_to_hint` / `send_hint` / `send_all`）签名保持不变，
只是内部池化，不影响 Assign / keepalive / mesh。

### 其它

- 启动横幅新增 `TCP subflows : N (aggregate ~Nx ...)`，
  `udp_rotate_every = 0` 时改为 **warn**（明确提示单流被钉在单窗口），
  `<16` 时 warn（持续乱序），默认 64 打印聚合信息。
- 修了 `tcp_write_loop` 的 abort 分支：`select!` 里 abort 直接 `return`，
  不再把已移入 `batch` 的包写出去；`recv_many` cancel-safe，缓冲自动归池。

### 必须确认的边界

**外层仍是 TCP**：丢段必重传、其后数据必须等待；seek 时旧 range 数据已排在
管道里，TCP 不能丢弃。本轮消除的是「单窗口天花板」和「每包分配」，
不是 TCP 固有的 HOL。要让 4 倍聚合真正落地，还需：

1. `ss -ti` 确认每条子流都是 **bbr**，`tc qdisc show` 是 **fq**；
   若仍是 cubic，单连接一个丢包就砍半，聚合也有限。
2. `subflows >= 4`（启动横幅会打印）。
3. 两端 `udp_rotate_every` 一致（不一致也能通，只是段节奏不同）。
4. 若仍出现约每 10 秒的短促下探，那是 BBRv1 `PROBE_RTT`，不是本代码。

若以上都满足而单流仍远低于 200 Mbps，则瓶颈是 **TCP 载波自身的拥塞控制与
队头阻塞**——这是协议性质，继续调用户态代码无法突破；结构性解法是 UDP
载波（上游项目本身就是 UDP PSK VPN）。

### 测试

`transport.rs` 净增 1 个测试 `unordered_flow_can_be_pinned_explicitly`
（`0` 回退仍可用），改写 `unordered_flow_rotates_in_long_in_order_runs`
（段内 64 包不换子流、跨段访问全部子流、不同流仍按 hash 铺开）与
`rotation_epoch_defaults`（有序 0 / 无序 64）。`config.rs` 两个测试同步为
默认 64 并保留 `0` 回退断言。

本环境无 Rust 工具链，**未做真实编译验证**；已完成全量括号配平、
所有 `mpsc::Sender`/`Receiver` 签名、`choose_tx`/`choose_slot` 的 async
与 await、`Buf` 生命周期、`send_all` 容量保护逐点核对。

---

## 本轮：突破 50–80 Mbps 天花板，修复 seek 后暴跌到 10 Mbps

### 两个现象，两条独立的根因

用户实测（链路与带宽无问题）：刚连接即时下载 **50–80 Mbps**，期望 ≥150；
拖动视频进度条后**暴跌到 10 Mbps 甚至更低**，且恢复很慢。

#### 根因一：批量 I/O 从未生效（起步天花板的直接原因）

`Batcher::default()` 的 `busy = false`，而补货循环的条件是
`batch.len() < BATCH_MAX && batcher.should_wait()`：

```
busy=false → 不进补货循环 → batch 永远 1 个包
→ record(1) → busy 仍 false → 永不打开
```

**自锁**。四条热路径（server 的 carrier→TUN / TUN→carrier、client 的
TUN→net / net→TUN）全部每包一次 channel send + 一次 worker 唤醒。
前两轮「零拷贝」「批量 I/O」的收益因此几乎全部落空，这正是 50–80 Mbps
稳定天花板、以及当时「收益很少」的原因。

**修正**：删掉 `Batcher`，改为**零超时非阻塞 drain**。
`BATCH_DRAIN_TIMEOUT = Duration::ZERO`；`tokio::time::timeout` 先 poll
future，已排队的包立即取走、空源第一次 poll 就返回，因此突发瞬间攒满 32
包、单包交互式流量零额外延迟（也不再付 50 µs 税）。

#### 根因二：seek 突发打爆浅队列 → 接收窗口收缩 → QUIC cwnd 坍缩

下载方向的入站路径原本是：

```
一次 read(2) 拿到 128 KiB（约 90 帧）
  → FrameReader 逐帧 next_frame
  → 每帧 frame[..n].to_vec()（堆分配）
  → 每帧 inbound.send().await（一次 channel 原子 + 唤醒）
  → 通道深度仅 128 帧（~190 KB，150 Mbps/66 ms BDP 的 15%）
```

seek 产生几百帧突发 → 通道瞬间填满 → 子流 reader 阻塞在 `send().await` →
**停止读 socket** → 内核 rcvbuf 满 → TCP 通告窗口收缩 → 发送端停摆一个 RTT
→ QUIC 的 PTO 触发、cwnd 坍缩到最小 → 之后要多个 RTT 慢启动爬回来。
「暴跌到 10 Mbps 且恢复慢」正是这个波形。服务端出站侧（512 帧→原 128）
同理会把背压一路传到 TUN reader，产生**真实丢包**。

**修正**：

| 改动 | 说明 |
| --- | --- |
| `FrameReader::try_frame()` | 抽出同步解析（纯重构）；一次 `read` 后把缓冲里所有完整帧 drain 出来 |
| `tcp_read_loop` 批量 hand-off | 通道元素 `T` → `Vec<T>`，一次 read → 一批（最多 32 帧）→ 一次 send |
| 入站零分配 | 帧缓冲改用 `BufPool`，消费完 drop 归还池；删掉每帧 `to_vec()` |
| 消费侧 `HubInbound` / `ClientInbound` | 持有当前批的 `VecDeque` 游标，每批只做一次 `rx.recv().await` |
| `TCP_INBOUND_DEPTH = 64`（批） | 64×32 = 2048 帧 ≈ 2.9 MB，超过 BDP |
| `TCP_CHANNEL_DEPTH` 128 → **512** | 出站通道同样清空 BDP；writer 的 `try_recv` 常驻 drain，稳态不排队 |
| spill 阈值 16/32 → **64** | 150 Mbps 下正常突发会合法积压几十帧；16 帧阈值把**已钉住**的 QUIC 流反复弹到别的子流，重新制造上一轮刚消除的乱序 |
| `TCP_NOTSENT_LOWAT` 16 KiB → **64 KiB** | 16 KiB 只是 66 ms BDP 的 1.3%，写者推一批就等 ACK，外层 cwnd 饥饿；64 KiB ≈ 一个 writer batch，延迟仍仅 ~3.4 ms（远低于旧 512 KiB 的 41–82 ms）|

不同 QUIC 连接仍按内层 5 元组哈希分散到不同子流，`--subflows` 聚合能力不变；
真 stall 由 64 帧阈值逃生。

### 边界：这一轮**仍然不能**修掉什么

外层仍是 TCP：丢段必重传、其后数据必须等待；seek 时旧 range 的数据已经排在
管道里，TCP 不能丢弃，新数据要等它排空 —— 这是载波固有的 HOL。本轮消除的是
**我们自己制造的停顿、乱序和丢包**。路径有真实丢包时视频仍会 stall，结构上
只有换 UDP 载波才能根治。约每 10 秒一次的短促卡顿仍是 BBRv1 的 `PROBE_RTT`。

### 核对

括号配平全通过；所有 `mpsc::Sender` / `Receiver` 签名、4 处通道构造、
2 处 `recv_shard`、tag 闭包与 `Buf` 生命周期逐点核对。顺带修了首帧
`Buf` 的一个顺序问题：`BufPool::take()` 返回 `len=0`，必须 `set_len(n)`
之后才能用 `&first[..n]` 做 validator 校验，否则越界。

新增 3 个 `batch.rs` 测试（零超时断言、`fan_out` 顺序与空批）；原有
`transport.rs` 17 个测试中，两个 spill 测试用 `THRESHOLD + 1` 自动适配新值。
本环境无 Rust 工具链，**未做真实编译验证**。

---

## 本轮：修复 QUIC / 视频流（UDP-in-TCP）卡顿

### 症状与归因

用户反馈 QUIC 视频流在 TCP 载波下明显卡顿、LAG。此前的「QUIC 延迟优化」
把 `UDP_ROTATE_EVERY` 从 16 调到 **4**，出发点是「更频繁轮转 = 更少的包
被卡在任意一条子流的 stall 后面」。实际效果相反，根因是**我们自己制造的
系统性乱序**：

1. 服务端 `hub.queue` / 客户端 `send_hint` 按 `spin`（每 4 包 +1）把**一条**
   QUIC 流的包散布到所有子流；
2. 每条子流有独立的拥塞窗口、RTT 与重传队列，包到达时间天然错开；
3. 客户端入站 `recv_sharded` 的 `shard` 就是子流索引，`batch.push((shard % workers, ...))`
   —— **按子流分派 worker**，于是同一条流的包由多个 worker 并发写同一个
   TUN fd，顺序完全不确定；
4. QUIC 的 loss detector 把 3 包乱序判为丢包 → cwnd 坍缩 → 多个 RTT 才恢复，
   视频码率反复下调、缓冲、卡顿。**4 包的 run 恰好落在阈值上**，所以调小
   轮转周期反而加重了症状。

代码注释里其实早已写明「QUIC reordering threshold 是 3，持续乱序 = 持续
丢包」，但常量被朝相反方向调整了。

### 修复

| 改动 | 位置 | 说明 |
| --- | --- | --- |
| `UDP_ROTATE_EVERY` 4 → **0** | `transport.rs` | 无序流默认**钉住一条子流**：单 shard → 单 worker → 严格有序、RTT 稳定 |
| 新增 `DEFAULT_UNORDERED_ROTATE = 0` | `transport.rs` | 作为配置默认值；`UDP_ROTATE_EVERY` 保留为别名 |
| `TcpOptions.rotate_unordered` / `TcpClient.rotate_unordered` | `transport.rs` | 两处 `rotate_every()` 改读配置值，不再用硬编码常量 |
| `UNORDERED_SPILL_BACKLOG` 8 → **16** | `transport.rs` | 钉住后 spill 是唯一会移动流的机制；阈值太低会让一次短暂突发把健康视频流弹到别的子流，反而制造乱序。16 仍能在真 stall 前逃生 |
| `udp_rotate_every` / `--udp-rotate-every` | `config.rs` | 两端可配，默认 0；非 0 时恢复旧的按 run 打散（启动横幅会 warn） |
| `TCP_QUICKACK` | `net.rs` | Linux 建连时请求立即 ACK，缩短初始窗口增长与丢包恢复阶段的 delayed-ACK 等待（一次性 hint，失败仅 debug） |

不同 QUIC 连接仍按内层 5 元组哈希分散到不同子流，`--subflows` 的聚合能力
不变；只有**单条**流不再打散。真 stall 由 spill 逃生（子流积压 > 16 帧或
连接断开时改投最空闲子流），此时本来就已是丢包事件，额外乱序无代价。

顺带修了测试里一处 `rotation_epoch(0, true)` 的类型笔误（只在
`cargo test` 下才编译，之前的 `cross build` 没暴露）。

### 配置

```json
{ "transport": "tcp", "udp_rotate_every": 0 }
```
```bash
--udp-rotate-every 0
```

两端各自生效、无需一致（与 `padding` 不同，它不改变帧布局），但建议一致。
启动横幅新增 `QUIC / video : PINNED to one subflow (no reordering)`；配成
非 0 时会打印 warn。

### 边界：这一轮**不能**修掉什么

外层仍是 TCP，丢段必重传、其后数据必须等待 —— **队头阻塞是载波的属性，
不是调度器的**。本轮消除的是我们自己造成的乱序，不是 TCP 自身的 HOL。
另外两种残留卡顿与本轮无关：

- 约每 10 秒一次短促卡顿：BBRv1 的 `PROBE_RTT`（cwnd 短暂降到 4 包）
- 路径有真实丢包时视频仍会 stall：结构上只有换 UDP 载波才能解决

### 测试（净增 4 个，另改写 2 个原有测试）

- 改写 `rotation_epoch_defaults_are_pinned`：两种协议默认都钉住，显式轮转仍可用
- 新增 `unordered_flow_is_pinned_while_healthy`（核心回归）：健康状态下
  counter 从 0 到 `u32::MAX/2` 都不换子流；同时验证不同流仍按 hash 铺满所有子流
- 新增 `explicit_unordered_rotation_still_scatters`：非 0 配置仍能打散
- 改写 `unordered_flow_spills_when_slow`：真 stall 仍会逃生（阈值 16）
- 新增 `config.rs::udp_rotate_is_configurable_and_defaults_to_pinned`：
  默认值、JSON 与 CLI 覆盖；`tcp_rotate_default_is_pinned` 补一条断言

本环境无 Rust 工具链，**未做真实编译验证**；已完成全量括号配平、
所有 `TcpOptions` / `ClientArgs` / `ServerArgs` / `ClientConfig` /
`ServerConfig` 字面量构造点核对、`missing_docs` 核对与续行字符串检查。

---

## 本轮：`chnroute` 模式新增 `precluded_ips`（优先级高于 chnroute 文件）

### 需求

在 `chnroute` 模式下新增配置项 `precluded_ips`：支持**单个 IP、多个 IP、
CIDR 段**，用英文逗号 `,` 分隔；**优先级高于 chnroute 文件**；用途是把
服务端 IP 提前预置排除在 TUN 接口路由之外。

```json
{
  "mode": "chnroute",
  "chnroute": "/etc/shadowvpn/chnroute.txt",
  "precluded_ips": "203.0.113.7, 8.8.8.8, 198.51.100.0/24"
}
```
```sh
--precluded-ips "203.0.113.7,8.8.8.8,198.51.100.0/24"
```

裸 IP 视为 `/32`；CIDR 的主机位会被掩码归零（`1.2.3.4/24` → `1.2.3.0/24`）；
空白与空项忽略。**仅 `chnroute` 模式生效**，其他模式下忽略并 warn，
`gfwlist` / `chinadns` 行为完全不变。

### 优先级如何体现

`chnroute` 模式原本是「China 集合取反 → 生成 CIDR 前缀 → 装进 TUN」。
现在 `precluded_ips` 在取反**之前**并入 deny 集合：

```
merged(China set ∪ protected ranges ∪ precluded_ips) → invert → CIDR → install
```

因此即使某个服务端 IP **不在** chnroute 表内（本来会被判定为国外、装进
TUN），也会被挖掉、保持直连。这正是「优先级高于 chnroute 文件」。

### 三层保护（防止加密包回流成放大环路）

| 层 | 位置 | 作用 |
| --- | --- | --- |
| 1 | `spawn_chnroute_only` 的 `deny.extend(...)` | 取反前挖掉，压根不生成覆盖它的前缀 |
| 2 | `router.exclude(base)` 对 `/32` 项 | 借用 `TunRouter` 已有的单地址排除集 |
| 3 | `install_prefixes(list, blocked)` | 路由 syscall 前最后检查两段是否相交，命中即拒装 |

第 3 层是独立于补集算法的后盾：新增 `chnroute::prefixes_intersect()` /
`prefix_range()`，任何**部分重叠**的待装前缀都会被拒绝并 warn。

### 解析与校验（`chnroute::parse_precluded_ips`）

- 返回 `Err(Vec<String>)` 列出**每一个**非法项 → `ConfigError::Invalid`
  硬报错。理由：静默跳过一个写错的服务端 IP，等于没保护，风险高于拒绝启动
- IPv6 明确拒绝（`parse::<Ipv4Addr>()` 失败）——本模式的路由体系是 IPv4-only
- `/0` 单独拒绝：会排除整个 IPv4 空间、一条隧道路由都不剩
- 补集为空时也新增了 `anyhow::ensure!(prefix_count > 0, ...)` 拒绝启动

`resolve_policy` 里 CLI 覆盖 JSON（整体替换，不合并）；非 chnroute 模式把
`PolicyConfig.precluded_ips` 置空并 warn。

### 配置接线

| 文件 | 改动 |
| --- | --- |
| `src/config.rs` | `FileConfig.precluded_ips: Option<String>`、`ClientArgs` + `--precluded-ips`、`empty()`、解析/校验/warn、`PolicyConfig` 字段；顺带把 `--mode` 帮助文字补上 `chnroute` |
| `src/policy/mod.rs` | `PolicyConfig.precluded_ips: Vec<(Ipv4Addr,u8)>`、`use std::net::Ipv4Addr`、deny 并入、日志、`install_prefixes` 传 blocked |
| `src/policy/chnroute.rs` | 新增 `parse_precluded_ips` / `parse_ip_or_cidr` / `prefix_range` / `prefixes_intersect`；`cidr_to_range` 改为委托 `prefix_range` |
| `src/policy/route.rs` | `install_prefixes` 增加 `blocked` 参数与相交检查 |
| `README.md` | 配置表新行、流程图、决策表、示例、独立小节 |

`FileConfig` 注释里提到桌面端 `ProfileConfig`（`deny_unknown_fields`）镜像：
该 crate 不在本仓库内，若 GUI 会写出此字段需同步加 `precluded_ips`。
`src/uri.rs` 的 `FileConfig { ..Default::default() }` 构造不受影响；该字段
是字符串而非路径，会随 `shadowvpn://` URI 一起导出（跨设备通用）。

### 测试（新增 6 个，原有全保留）

- `chnroute.rs` +4：混合列表解析与归一化、非法项全量返回、
  `prefixes_intersect` 部分重叠、**precluded 覆盖 chnroute 表外 IP 的优先级**
  及「生成的任何前缀都不与 precluded 相交」（共 13 个）
- `route.rs` +1：blocked 前缀在 syscall 前被拒绝（共 8 个）
- `config.rs` +1：JSON/CLI 解析与覆盖、非法项报错、`/0` 报错、
  非 chnroute 模式忽略且 chinadns 侧 DNS 设置不变（共 35 个）

本环境无 Rust 工具链，**未做真实编译验证**；已完成全量括号配平、
`missing_docs` 核对、所有 `PolicyConfig` / `FileConfig` / `ClientArgs` 字面量
构造点与 `install_prefixes` 调用点核对。

---

## 本轮：新增 `chnroute` 模式（纯按 IP 分流，不启动 DNS 子系统）

### 需求

新增一个独立模式 `chnroute`，**不改变 `chinadns` / `gfwlist` 的任何行为逻辑**。
给出 `chnroute` 文件后：表内 IP 直接排除（直连），表外 IP 直接进 TUN，
**无需等待 DNS 查询后再判断是否走隧道**。因此 `dns_listen`、`dns_local`、
`dns_remote`、`cache_file`、`prewarm` 在该模式下无用，不必声明。

### 实现：独立分支，原两条路径零改动

`spawn()` 在原有前置检查之后加一个 early return：

```rust
if cfg.mode == Mode::ChnRoute {
    return spawn_chnroute_only(...).await;
}
```

下面 `gfwlist` / `chinadns` 的主体代码**一字未改**（只把返回的两个字段包了
`Some(...)`，语义等价）。`proxy.rs` 里 `match self.mode` 补了 `ChnRoute =>
return None` 以满足穷尽性——该模式下根本不会构造 `Resolver`。

### `chnroute.rs`：把 China 集合取反

原有 `ChnRoute` 已是「合并排序的 `[start,end]` 区间 + 二分查找」，新增：

| 函数 | 说明 |
| --- | --- |
| `complement_prefixes(&[(Ipv4Addr,u8)])` | 覆盖「表外所有 IPv4」的最小 CIDR 集合 |
| `protected_v4_cidrs()` | 永不进 TUN 的固定段 |
| `invert()` | 求合并区间的补集空隙，处理 `u32::MAX` 边界 |
| `range_to_cidrs()` | 区间拆最少对齐 CIDR，**全程 `u64`**（`/0` 不溢出）|
| `cidr_to_range()` | CIDR → 闭区间 |

**挖掉的地址**（否则补集含 loopback / LAN / 组播 / 服务端自身，会断网或把
加密包塞回 TUN 形成放大环路）：`0/8`、`10/8`、`100.64/10`、`127/8`、
`169.254/16`、`172.16/12`、`192.168/16`、`198.18/15`、`224/4`、`240/4`，
外加运行时追加的 VPN 服务端 `/32`、物理源 `/24`、TUN 自身 `/24`。

因此**永不安装 `0.0.0.0/0`**。`install_prefixes` 另有后盾：任何覆盖
`excluded`（服务端 IP）的前缀一律拒装。China 集合为空时直接拒绝启动 —
否则补集就是整个互联网。

### `route.rs`：批量前缀路由

- `TunRouter` 新增 `prefixes: Mutex<Vec<(Ipv4Addr,u8)>>`
- `install_prefixes()` 逐条 `modify_route(..., prefix, true)`，单条失败仅
  debug 并继续，返回成功数
- `delete_all()` 增加删除这些前缀 → `RouteGuard` 退出时自动清理
- `prefix_contains()` 用于上述后盾检查

`modify_route` 三个平台实现本来就接受任意 `prefix`，无需改平台代码。
几千次 syscall 放在 `spawn_blocking` 里，不阻塞 runtime；启动日志打印数量与耗时。

### `chnroute` 模式明确不启动的东西

| 原 DNS 模式行为 | chnroute 模式 |
| --- | --- |
| bind `dns_listen` + `proxy::serve` | 不启动（`PolicyHandle.task = None`）|
| TUN 上拦截 UDP/53 | 不拦截（`resolver = None`，`dns_slot` 保持 None）|
| 装 DNS attract `/32`（含表内的国内 DNS）| **不装** — 表内 IP 必须直连 |
| 装 `dns_remote` `/32` | 不装 — 由补集前缀覆盖 |
| DNS cache / `CacheGuard` / prewarm | 不创建、不写盘 |
| Magic DNS | 强制关闭（它需要 proxy）|

`PolicyHandle` 的 `task` / `resolver` 改为 `Option`；`client.rs` 四处适配
（`policy_task_result` 无 task 时 pending、dns_slot 直接 clone Option、
`shutdown_policy` 条件 abort、启动日志分行）。对两个原模式完全等价。

### 配置

```json
{
  "server": "vpn.example.com:8388",
  "password": "...",
  "mode": "chnroute",
  "chnroute": "/etc/shadowvpn/chnroute.txt"
}
```

`resolve_policy` 在 `mode == ChnRoute` 时把 `prewarm` 清空、`cache_file` 置
`None`、`magic_dns` 置 `false`（显式声明也无效），`dns_*` 保留默认值但
`spawn` 不再使用。唯一必需的是 China 集合：`--chnroute` / `--geoip` /
随程序分发的 `GeoLite2-Country.mmdb`（`bundled_geoip` 已放行该模式）。

**一个例外**：`resolve_server` 在 TUN 建立前仍用默认 `dns_remote` /
`dns_local` 解析服务端主机名（若 `server` 是域名）。这是启动前的物理接口
查询，与分流无关，也无需在配置中声明。

### 测试

- `chnroute.rs` +6：`range_to_cidrs` 最小拆分与 `/0`、`invert` 边界、
  补集「国内/保护段不覆盖、国外全覆盖」、全表补集为空、非法前缀
- `route.rs` +2：`prefix_contains` 对齐、空列表 no-op
- `policy/mod.rs` +1：模式解析 / `is_enabled` / `needs_dns_proxy`
- `config.rs` +1：缺 China 集合报错、无需声明 DNS 参数、显式声明也被忽略、
  **chinadns 侧 DNS 设置保持不变**

原有测试全部保留。本环境无 Rust 工具链，**未做真实编译验证**；已完成
全量括号配平、`missing_docs` 核对、所有 `match mode` 穷尽性核对、
`PolicyHandle` 全部使用点与 `ClientArgs::resolve(self)` 所有权核对。

---

## 本次新增的两个可配置项

| 配置项 | 取值 | 默认 | 说明 |
| --- | --- | --- | --- |
| `transport` | `udp` / `tcp` | `udp` | 载波协议。UDP 保留原行为；TCP 走带 2 字节长度前缀的字节流 |
| `cipher` | `aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305` / `none` | `chacha20-poly1305` | `none` 表示不加密，明文透传，且不再要求 `password` |

两项互相独立：`udp + none`、`tcp + aes-256-gcm` 等四种组合都可用。
**两端必须配置一致**——协议不协商，配错就是一个「解不开包」的黑洞。

用法：

```bash
# 服务端：TCP + 不加密
shadowvpn-server -l 0.0.0.0:8388 -t tcp -m none --tun-ip 10.9.0.1 --peer-ip 10.9.0.2

# 客户端：TCP + ChaCha20
shadowvpn-client -s vpn.example.com:8388 -t tcp -m chacha20-poly1305 -k 'pw'
```

JSON 配置：

```json
{
  "server": "vpn.example.com:8388",
  "password": "correct horse battery staple",
  "cipher": "chacha20-poly1305",
  "transport": "tcp"
}
```

## TCP 载波：为什么必须加长度前缀

UDP 的一个数据报就是一个帧，内核保证边界；TCP 是字节流，没有边界。
因此 TCP 上每帧前加 2 字节大端长度，长度覆盖的正是「UDP 本会发送的那一份字节」：

```text
[ len: u16 big-endian ] ++ [ obfs 头(可选) ++ salt ++ AEAD(密文 ++ tag) ]
```

- 单帧上限 65535 字节；更大的包被丢弃并记录日志（读取时会把超长帧排空，保证后续帧不错位）
- 长度前缀本身不加密不认证：注入者只能伪造一个超大的 `len` 迫使断连，改不了帧内容（AEAD tag 会拒）
- 服务端每个客户端一条长连接，客户端断线后自动重连（最多 10 次，之后退出交给 supervisor 重启）
- 所有连接都开启 `TCP_NODELAY`：隧道里是小包流，Nagle 合并会引入额外延迟

## 改动清单

### 新增文件
- `src/transport.rs` — `Transport` 枚举（`Udp` / `TcpServer` / `TcpClient`）、`TcpHub`（多连接聚合为单一收包源）、`TcpClient`（单连接 + 监督任务自动重连）、TCP 分帧读写

### 修改文件
- `src/net.rs` — 新增 `bind_tcp_listener` / `connect_tcp_stream` / `configure_tcp_stream`（含 `TCP_NODELAY` 与缓冲区调优）
- `src/crypto.rs` — `Cipher` 增加 `None` 变体（别名 `plain` / `plaintext`），`key_len`/`salt_len` 为 0；`encrypt_packet` / `decrypt_packet` 在 `None` 下直通；`Cipher::is_none()`
- `src/protocol.rs` — `crypto_overhead` 对 `none` 返回 0；新增 `TCP_LEN_PREFIX` / `MAX_TCP_FRAME` / `max_tcp_frame_size`
- `src/config.rs` — 新增 `TransportKind`（`DEFAULT_TRANSPORT = Udp`）、`FileConfig.transport`、`ServerConfig.transport`、`ClientConfig.transport`、CLI `-t/--transport`、`resolve_transport`；`resolve_crypto` 在 `none` 时不再要求 password
- `src/bin/server.rs` — 绑定逻辑按 `cfg.transport` 分支；两个转发循环改用 `Arc<Transport>`；启动横幅显示载波与「加密已关闭」告警
- `src/bin/client.rs` — 同样切换；`transport` 建立仍在 TUN 起来之前（Windows 源地址选择问题）
- `src/lib.rs` — 注册 `pub mod transport`
- `README.md`、`docs/reference/configuration.md`、`docs/reference/wire-protocol.md` — 文档同步
- `Cargo.toml` — 版本 0.7.0

### 未改动
TUN 设备、NAT/地址分配、mesh 子网路由、Magic DNS、策略路由、obfs 混淆等模块——它们工作在帧之上，与载波和加密方式无关，因此一行未动。

## 已知限制

1. **TCP 上的队头阻塞**：TCP 按序交付，一个丢包会阻塞后续所有 IP 包。隧道内再跑 TCP（即 TCP-in-TCP）时，丢包恢复会明显劣化。
2. **`cipher: none` 无任何保护**：明文、无认证、可被注入。仅用于可信链路、性能基线测量或调试。
3. **无协议协商**：两端 `transport` / `cipher` 配错不会报错提示，只会表现为大量「解包失败」日志。
4. **`cipher: none` 下 obfs 仍可叠加**，但 obfs 只是整形不是加密，不提供机密性。
5. **TCP 单帧上限 65535**：TUN MTU 接近 64 KiB 且开启加密时，个别包会被丢弃，建议 MTU ≤ 1400。

## 性能修正：从 ~15 Mbps 到 500 Mbps+

### 为什么只有 15 Mbps

单条 TCP 连接的吞吐上限约等于 `接收窗口 / RTT`。实测 15 Mbps 的根因是**客户端发起
连接的 socket 没有设置缓冲区**：`bind_tcp_listener` 设了 4 MiB，但
`connect_tcp_stream` 走的是 `TcpStream::connect`，用的是系统默认（常为几十 KB 到
几百 KB）。在 RTT 较高的路径上，窗口被压到几十 KB → 吞吐就被锁死在 15 Mbps 量级。
链路带宽再大也没用，这是协议层的窗口限制，不是 CPU 或带宽瓶颈。

### 四项修正

1. **修好 socket 缓冲区（根因）**
   `connect_tcp_stream` 改为用 `socket2` 手工建 socket，**在 connect 之前**设置
   4 MiB 收发缓冲区（connect 后再设对已建立的连接无效），非阻塞 connect + 等
   `writable()`。`configure_tcp_stream` 也对 accepted/connected 的流补设一次。
   `net.rs` 新增 `TCP_BUFFER_BYTES = 4 MiB`。

2. **批量 I/O**
   - 读：一次 `read` 拿到的数据可能含多个帧，`FrameReader` 循环解析，不再一帧一 syscall。
   - 写：`tcp_write_loop` 用 `try_recv` 把队列里待发的帧合并成一次 `write_all`，
     小包场景 syscall 数量下降一个数量级。

3. **多子流并行（`--subflows N`，默认 4，最大 16）**
   单连接的窗口上限无法靠调参突破，所以开 N 条连接并行。客户端按内层 IP 五元组
   哈希（`flow_hash`，FNV-1a）选子流——**在加密前对明文计算**，因为 AEAD 的随机
   salt 会让每条密文看起来毫无关联。同一条内层连接恒定落在同一子流，保证顺序；
   不同连接分散到各子流，共享 N 份窗口。服务端无需配置：它按同样的哈希在学到的
   多个 endpoint 中挑选，回程流量同样分散。keepalive 广播到所有子流，避免空闲的
   那条被对端回收。

4. **服务端多 endpoint 路由**
   `ClientEntry` 从单 `peer` 改为 `peers: Vec<SocketAddr>`（上限 16），`learn` 追加、
   `lookup` 按 `flow % peers.len()` 挑选、`unlearn` 仅在最后一个 endpoint 离开时才
   删除映射。

### 为什么没有用 yamux

yamux 在**单条 TCP** 上多路复用多个逻辑流。它能减少连接数和握手开销，但**无法突
破单连接的窗口/RTT 上限**——所有流共享同一个拥塞窗口和同一条按序交付的管道，吞吐
上限不变，队头阻塞也依旧。要达到 500 Mbps，需要的是多条物理连接各自的窗口，即
这里的 subflows 方案。两者并不冲突：若未来既要少连接又要高吞吐，可在每条子流上再
跑 yamux，但那会增加复杂度而不提升上限。

### 预期效果

| 场景 | 修正前 | 修正后 |
| --- | --- | --- |
| 高 RTT 路径，单连接 | ~15 Mbps | 窗口 4 MiB 后按 `窗口/RTT` 提升 |
| 4 子流 | — | 约 4 倍单连接吞吐 |
| 8–16 子流 | — | 接近链路或 CPU 上限 |

实际值取决于 RTT、丢包率与 CPU（AEAD 加解密是单核密集）。建议先用
`--subflows 4` 测，再逐步加到 8/16 观察收益递减点。

## UDP 封装进 TCP 隧道后慢（~12 Mbps）的原因与修正

### 先纠正上一轮的一个错误判断

上一轮我判断"QUIC 会把乱序当成丢包"，据此把 UDP 设计成"钉在一条子流、仅在积压时溢出"。
**这个判断是错的**：UDP 从不保证顺序，QUIC 有 packet number 和 ACK range，天生能消化
乱序。真正杀死内层 UDP 的不是乱序，而是**队头阻塞造成的整条流停滞（blackout）**。

### 真正的原因：单条 TCP 连接会整体停滞

一条 TCP 连接是**作为一个整体 stall 的**：丢一个 segment，其后所有已到达的数据都被内核
扣住等重传，持续一个 RTT，超时的话更久。

- **内层 TCP 不怕这个。** 它本身就有序、自带重传，外层 stall 只是"链路变慢了"，等一会
  继续按自己的窗口发，恢复很快。所以 TCP 流量拿到 subflows 后提升明显。
- **内层 UDP 怕得要命。** UDP 没有重传定时器，一条 UDP 流若被钉在单条子流上，就是
  **整整停滞一个 stall 的时长，一个包都收不到**。QUIC 这类会估计 RTT 的协议把这件事
  解读为链路灾难：PTO（probe timeout）触发，拥塞窗口被打到最小值，之后要靠许多个
  往返才能爬回来——这正是"稳定 12 Mbps 上不去"的表现形态。

所以 **`--subflows N` 对单条 UDP 流的收益，在"钉死 + 溢出"的策略下几乎为零**：绝大多数
时间它仍只在一条子流上跑，该 stall 的时候照样 stall。

### 修正：按内层协议采取相反的策略

`transport::pick_subflow()` 统一决策：

| 内层协议 | 放置策略 | 理由 |
| --- | --- | --- |
| TCP（`proto == 6`） | **钉死**在 hash 选中的子流 | 有序、自带丢包恢复；乱序会引发 dup ACK 与虚假快速重传，代价大于并行收益 |
| UDP 及其他 | **打散**到所有健康的子流 | 无重传定时器，必须避免整流停滞；UDP 容忍乱序 |

打散的实现要点：

1. **在最小 backlog 的子流集合中按 `hash ^ spin` 选取**。`spin` 每包递增——这是关键。
   如果只用 `hash`，一条 UDP 流的 hash 恒定，会永远落在同一个 index 上，等于没打散；
   混入每包变化的 `spin` 才能让**单条流**的包真正轮转开。
2. **排开正在积压的子流**：`backlog = TCP_CHANNEL_DEPTH - tx.capacity()`，重连中（无
   sender）视为 ∞。有了 `TCP_NOTSENT_LOWAT = 32 KiB`，write 会在内核未发送字节超限
   时阻塞，backlog 因此是真实的拥塞信号，积压的子流会被自动绕开。
3. 两端都这么做：客户端 `TcpClient::send_hint`，服务端 `TcpHub::queue`。UDP 打散
   **不需要两端对应**（UDP 无顺序要求），所以服务端学到的 endpoint 顺序与客户端的
   subflow index 不一致也无所谓。
4. 控制报文与 keepalive 仍按 `ordered = true` 处理（`send_on` / `send_all`），保持
   路径稳定。

### 为什么这能解决，而不是"更乱了"

把一条 UDP 流分散到 N 条子流后，某条子流 stall 时只有 `1/N` 的包被卡住，其余继续到达。
内层协议看到的是**延迟温和上升**而非**完全黑屏**，QUIC 的 PTO 不会触发，拥塞窗口不会
崩到最小。队头阻塞从"整流停摆"降级为"局部变慢"——这正是多子流对 UDP 唯一有意义的
价值。

### 配套保留的两项（上一轮已加，仍然必要）

- **BBR 拥塞控制**（Linux，`TCP_CONGESTION`）：CUBIC 在深缓冲隧道上会周期性砍半窗口。
- **`TCP_NOTSENT_LOWAT = 32 KiB`**：压浅内核队列，削掉 bufferbloat 延迟，并让 backlog
  信号真实可信。

### 预期效果与调优

| 场景 | 上一版 | 修正后 |
| --- | --- | --- |
| 内层 TCP 多连接 | 已随 subflows 提升 | 不变（仍钉死） |
| 单条 UDP / QUIC 流 | ~12 Mbps（实际钉在单子流） | 随 subflows 近似线性提升 |
| 子流 stall 时 | 整条 UDP 流停摆 | 仅 1/N 包延迟上升 |

QUIC 是单五元组，**只有打散才能让它吃到多子流的带宽**。建议 `--subflows 8` 起步测，
用 `iperf3 -u -b 200M` 和实际 HTTP/3 下载对照。若确实遇到乱序敏感的应用（极少），
可把 `spin` 改为按批次递增（如 `counter >> 3`）以降低乱序粒度。

## 内层 TCP 流在 subflows=8/16 下仍只有 ~50 Mbps 的原因与修正

### 根因：`SO_RCVBUF` 是个吞吐陷阱

上一版我"修好 socket 缓冲区"的方式是调用 `set_recv_buffer_size(4 MiB)`。**这恰恰是
50 Mbps 的直接原因**——Linux 上有两个行为叠加：

1. `SO_RCVBUF` 会被 clamp 到 `net.core.rmem_max`，**默认 208 KiB**。请求 4 MiB，实际
   只拿到 208 KiB。
2. **只要调用了 `SO_RCVBUF`，内核就会置 `SOCK_RCVBUF_LOCK`，从而禁用 TCP 接收窗口
   自动调优**。自动调优本来能把窗口增长到 `net.ipv4.tcp_rmem[2]`（默认约 6 MiB）。

两者叠加 = 窗口锁死在约 416 KiB。按 `window / RTT` 计算，66 ms RTT 下：

```
416 KiB × 8 / 0.066 s ≈ 50 Mbps
```

**与你实测的 50 Mbps 精确吻合。** 这也解释了为什么 subflows 从 8 加到 16 没用：每条
子流的窗口都被锁死，加多少条都一样。

### 修正（三项）

1. **改用 `SO_RCVBUFFORCE`**（`=33`，需 `CAP_NET_ADMIN`，VPN 通常以 root 运行）
   绕过 `rmem_max` 的 clamp，拿到完整的 4 MiB 窗口。
2. **失败时故意不设 `SO_RCVBUF`**（关键）
   若没有 `CAP_NET_ADMIN`，**什么都不设**，让内核自动调优继续工作（上限 6 MiB，是
   208 KiB 的 ~30 倍）。绝不能回退到普通 `SO_RCVBUF`——那会把窗口锁在 208 KiB，
   比不设还慢一个数量级。
   发送缓冲无自动调优可失去，故 `SO_SNDBUFFORCE` 失败时回退普通 `SO_SNDBUF` 即可。
3. **启动时回读并告警**
   读回 `SO_RCVBUF`（Linux 返回 `sk_rcvbuf`，是设定值的 2 倍），若低于请求值就
   warn，并给出按每 100 ms RTT 折算的单子流上限，让"窗口不够"这件事显式可见，
   而不是表现为莫名的慢。

同时把 `TCP_NOTSENT_LOWAT` 从 32 KiB 提到 **512 KiB**：32 KiB 会让写端在管道未填满时
就被判定不可写，在高 BDP 路径上直接限流。

另外为有序流加了回退：pinned 子流断连重连中时，改投最空闲的存活子流——重连本身
已经造成乱序，此时丢弃全部包不如换条路走。

### 期望值：单条内层 TCP 流的天花板

内层 TCP 被钉在单条子流上（保证有序），所以单流上限 = 该子流的 `window / RTT`。
窗口 4 MiB 时：

| RTT | 单条内层 TCP 流 |
| --- | --- |
| 10 ms | ~3.3 Gbps |
| 30 ms | ~1.1 Gbps |
| 66 ms | ~500 Mbps |
| 150 ms | ~220 Mbps |

所以 **66 ms RTT 上想要 500 Mbps，必须窗口达到 4 MiB**（本次修正正好做到这一点），
且内核确实放行。内层 UDP 会打散到所有子流，不受这个单流上限约束。

### 上线前请确认（sysctl）

若启动日志出现窗口告警，或 `ss -ti` 看不到预期窗口，请执行：

```sh
sysctl -w net.core.rmem_max=16777216
sysctl -w net.core.wmem_max=16777216
sysctl -w net.ipv4.tcp_rmem='4096 1048576 16777216'
sysctl -w net.ipv4.tcp_wmem='4096 65536 16777216'
sysctl -w net.ipv4.tcp_congestion_control=bbr
sysctl -w net.core.default_qdisc=fq
```

并用 `ss -ti` 确认 `bbr` 生效、**qdisc 为 `fq`**（BBR 配 `fq` 以外的队列表现很差）。
以 root 运行则无需上述 sysctl，`SO_RCVBUFFORCE` 会直接绕过限制。

### 验证清单

1. 启动日志无 "TCP receive window is only ..." 告警
2. `ss -ti` 显示 `bbr`，且 `rcv_rtt`/`rcv_space` 达到 MB 级
3. `iperf3 -c <隧道对端> -P 8` 多条流聚合 ≥ 500 Mbps
4. `iperf3 -c <隧道对端>` 单条流视 RTT 达到上表预期值
5. 对比 `--subflows 1 / 4 / 8 / 16` 的聚合吞吐，确认递增

## UDP-in-TCP 在 4 subflows 下只有 ~60 Mbps 的原因与修正

### 诊断：乱序被误判为丢包

上一版把 UDP 打散改成**逐包轮转**（`spin` 每包 +1）。方向是对的，但粒度太细：

一条 UDP 流的包被轮流送到 N 条子流上，而各子流的队列深度、RTT、丢包情况都不同，
于是接收端**持续乱序**。QUIC 的乱序阈值是 3 个包，iperf3 UDP  likewise —— 持续乱序
会被解读为**持续丢包**，触发虚假丢包检测，拥塞窗口反复坍缩，流量根本爬不起来。

这就解释了"为什么 subflows 更多反而更慢"以及"为什么 UDP-in-TCP 比 TCP-in-TCP 还慢"：
TCP-in-TCP 被钉死在单条子流上，**完全有序**；UDP 那边却是每包乱序。

### 修正一：轮转粒度从"每包"改为"每 16 个包"（`UDP_ROTATE_EVERY = 16`）

`spin = counter.fetch_add(1) / UDP_ROTATE_EVERY`

形成**有序运行段（in-order runs）**：连续 16 个包走同一条子流（段内严格有序，乱序
计数器和 QUIC 丢包检测保持安静），段与段之间再换下一条。

- 16 个 1400 字节的包在 100 Mbps 下约 1.8 ms —— 一个 RTT 内会轮转几十次
- 所有子流**始终同时在飞**，窗口照样叠加，并行收益不丢
- 乱序只发生在段边界，且恰好落在"本来就要等"的场景

这是"打散"与"有序"之间的调节旋钮：设为 `1` 回到逐包轮转（仅接收端真的不怕乱序时
有用），调大则更接近钉死。

### 修正二：TCP 载波的默认 MTU 从 1400 提到 1500（`DEFAULT_TUN_MTU_TCP`）

UDP 载波保留 1400，因为外层 UDP 数据报要留出 IP/UDP 头与加密开销的余量，避免路径上
被分片。

TCP 载波**没有这个约束**——TCP 字节流由内核按自己的 MSS 分段，多 100 字节不会造成
外层分片。而 1400 的隧道 MTU 会让 UDP 应用惯用的 **1460 字节**数据报（1500 - 20 IP -
8 UDP）在隧道内被 **IP 分片**，分片会显著降低吞吐并放大丢包影响。

所以 TCP 载波默认 MTU = 1500，让 1460 字节的应用数据报完整通过。显式 `--mtu` 始终
优先，两种载波都适用。

### 预期效果

| 场景 | 修正前（4 subflows） | 修正后 |
| --- | --- | --- |
| UDP in TCP | ~60 Mbps | 100 Mbps+ |
| TCP in TCP | ~100 Mbps | 不变（仍钉死有序） |

内层 UDP 现在会打散到所有子流（并行收益），同时保持段内有序（不触发虚假丢包检测）。

### 调优建议

- 若某应用对乱序极敏感：调大 `UDP_ROTATE_EVERY`（32 / 64）
- 若接收端确实不怕乱序（如自研协议）：设为 `1` 取最大打散
- `--subflows` 建议 4 起步，配合 `--mtu 1500`（TCP 载波已默认）测试
- 测 UDP 吞吐用 `iperf3 -c <对端> -u -b 200M`，注意 iperf3 自身会报告丢包/乱序统计，
  这正是判断 `UDP_ROTATE_EVERY` 是否合适的最佳指标

## 吞吐：从 ~100 Mbps 到多核并行（目标 500 Mbps）

### 两个瓶颈叠加

实测 TCP-in-TCP 与 UDP-in-TCP 都卡在约 100 Mbps。原因有两个，且是叠加的：

**瓶颈一：发送窗口被锁死（约 100 Mbps 的天花板）**

`apply_tcp_buffers()` 的发送侧犯的正是接收侧文档里警告过的错误：
`SO_SNDBUF` 会被 clamp 到 `net.core.wmem_max`（默认 208 KiB），**并且**设置它会置
`SOCK_SNDBUF_LOCK`，禁用内核的发送缓冲自动调优。于是发送窗口锁在约 208 KiB：

```
208 KiB × 8 / 0.066 s ≈ 25 Mbit/s（单子流）
× 4 子流 ≈ 100 Mbit/s
```

与实测吻合——所以加子流完全没用，每条子流的窗口都被锁死。

**修正**：`SO_SNDBUFFORCE` 失败时**不再回退 `SO_SNDBUF`**，什么都不设，让自动调优
接管（上限 `net.ipv4.tcp_wmem[2]`，默认 4 MiB）。并新增发送侧窗口告警日志。

**瓶颈二：单任务串行做 AEAD（约 100 Mbps 的另一半）**

服务端/客户端两个方向原本都是**单 reader + 单 processor**：所有子流的包汇聚到一个
mpsc 后，由一个任务串行 de-obfs → 解密 → 路由 → 写 TUN（或反向加密 → 发送）。AEAD
是每包 CPU 密集操作，单核吞吐远低于千兆；再加上 TUN 每包一次 syscall。

**修正**：拆成 **reader + N 个 worker**（`worker_count()`，取
`available_parallelism()` clamp 到 2..=8，默认 4）。分发键按方向选择：

| 方向 | 分发键 | 理由 |
| --- | --- | --- |
| 服务端 carrier→TUN | peer 哈希（`recv_sharded` 的 shard）| 多子流/多客户端天然分散 |
| 服务端 TUN→carrier | 内层 5 元组哈希（`classify`）| TUN 读出的是明文，可按内层流分散 |
| 客户端 TUN→net | 内层 5 元组哈希 | 同上 |
| 客户端 net→TUN | 子流索引 | 包都来自同一 server 地址，按子流分 |

**同一条内层连接恒定落同一 worker**，顺序得以保持；不同连接并行跑在不同核上。
控制消息（keepalive/assign/route push）解密后由各 worker 处理，共享状态
（routing / NAT / installer）全部通过 `Mutex` / `RwLock` 访问。

任务生命周期用 `JoinSet`：`join_next()` 等第一个结束（reader 或任一 worker），
然后 `abort_all()` 收尾——任一端失败即整体退出，语义与原 `select!` 一致。

### 新增 API

* `shadowvpn::worker_count()` — worker 数量
* `Transport::recv_sharded()` — 额外返回分片索引 `(n, peer, shard)`
* `TcpHub::recv_shard` / `TcpClient::recv_shard` — 分别按 peer 哈希、子流索引分片
* 客户端 `TcpClient` 的 inbound 通道携带子流索引 `(usize, Vec<u8>)`

### 上线前请确认

以 root 运行（否则 `SO_SNDBUFFORCE` / `SO_RCVBUFFORCE` 拿不到 `CAP_NET_ADMIN`，
退回自动调优，窗口上限约 4 MiB 而非 16 MiB）：

```sh
sysctl -w net.core.rmem_max=16777216
sysctl -w net.core.wmem_max=16777216
sysctl -w net.ipv4.tcp_rmem='4096 1048576 16777216'
sysctl -w net.ipv4.tcp_wmem='4096 1048576 16777216'
sysctl -w net.ipv4.tcp_congestion_control=bbr
sysctl -w net.core.default_qdisc=fq
```

`iperf3 -P 8` 测聚合（单流只能吃到一条子流）。启动日志若有窗口告警，按提示调 sysctl。

## 客户端重连策略可配置（原来连败 10 次就退出）

### 原来是什么行为

`transport.rs` 里两个硬编码常量：

```rust
const RECONNECT_DELAY: Duration = Duration::from_millis(500);
const MAX_RECONNECT_ATTEMPTS: u32 = 10;
```

每条子流连续拨号失败 10 次后 supervisor 返回；所有子流的 supervisor 都返回后，
入站通道的 sender 全部 drop，`recv()` 返回 `NotConnected`，relay 循环报错退出 ——
**进程就结束了**。在无人值守设备上，服务端重启一次客户端就没了。

### 新增两个配置项（仅客户端，TCP 模式）

| 配置 | CLI | 类型 | 默认 | 说明 |
| --- | --- | --- | --- | --- |
| `reconnect_interval` | `--reconnect-interval` | 秒 | 5 | 每次重连之间的等待，**单位是秒** |
| `reconnect_max` | `--reconnect-max` | 次 | `0` | 连续失败多少次后放弃；**`0` = 无限次** |

```json
{
  "server": "vpn.example.com:8388",
  "transport": "tcp",
  "reconnect_interval": 10,
  "reconnect_max": 0
}
```

```bash
shadowvpn-client -c client.json -t tcp --reconnect-interval 10 --reconnect-max 0
```

CLI 优先于 JSON，与其余字段一致。

### 两个 `0` 的含义不同，别混淆

| 字段 | `0` 的意思 |
| --- | --- |
| `reconnect_interval: 0` | **未设置** → 用默认 5 秒 |
| `reconnect_max: 0` | **无限次重试** → 永不放弃 |

这是有意的非对称：间隔不可能真的是 0 秒（会打成 SYN 风暴），而"放弃次数"为 0
天然读作"永不放弃"。解析逻辑在 `reconnect_policy()` 里集中处理，避免散落各处。

### 默认值变了（重要）

原行为是"连败 10 次退出"。现在默认 `reconnect_max = 0`，即**永不放弃**——
这正是本次诉求（你不希望它自己退出）。若想恢复"失败若干次后退出"，显式给一个正数。

间隔默认也从 500 ms 提到 **5 秒**：重连是低频事件，慢一点不会损失什么，
但能避免对一台正在重启的服务端持续猛打。

### 初次连接也走同一策略

原来 `TcpClient::connect` 里初次拨号失败直接 `?` 返回，进程立即退出——
那么服务端在客户端启动时恰好不可用，`reconnect_max` 就形同虚设。

现在抽出 `dial_retrying()`，初次连接与后续重连共用：
**启动时服务端不可用只是"第一次尝试失败"**，按同样策略重试。
只有达到上限才返回 `NotConnected` 让进程退出。

### 测试

* 未设置 → 默认间隔 + 无限次
* 显式值 → 秒数换算与上限均生效

## 样本二（sample02.txt）分析：66 字节包到底是什么

### 一、padding 已经生效，你的改动是对的

按 seq 重组双向 TCP 字节流，逐帧解析 `[u16 长度][u8 填充长度][载荷][填充]`
（70 个包 / 13.08 秒）：

| 方向 | 帧数 | 填充长度范围 | 均值 | 帧总长唯一值 |
| --- | --- | --- | --- | --- |
| 服务端→客户端 | 23 | 0 ~ 52 | 25.9 | 21 / 23 |
| 客户端→服务端 | 27 | **0 ~ 64** | 24.3 | 26 / 27 |

客户端上限已经从上一份样本的 **8** 变成 **64**，与服务端一致。
**padding 功能本身没有问题，无需修改。**（上一份样本客户端是 `0..=8`，
只有 9 种可能增量，所以长度打散不足；这次已经解决。）

### 二、66 字节包是纯 ACK，不是隧道帧

这是本次的核心结论。样本中 `cap == 66` 的包共 **29 个（占 70 个的 41%）**，
逐个检查：

```
载荷长度集合 : {0}          ← 全部为零
IP 总长集合  : {52}
TCP 数据偏移 : {32}         ← 20 字节固定头 + 12 字节选项（时间戳等）
flags 集合   : {0x10}       ← 纯 ACK，无 PSH/SYN/FIN
```

算术完全对上：

```
14（以太网头）+ 20（IP 头）+ 32（TCP 头含选项）= 66，载荷 = 0
```

**它是 TCP 接收方内核发出的确认包，长度与我们的隧道数据毫无关系。**

### 三、为什么"有规律地"出现

从抓包时间线看，几乎每一个带数据的包后面都跟一个 66 字节纯 ACK：

```
31  2.5528  36974->6543  0x18  1079 字节   ← 数据
32  2.7578  6543->36974  0x10    0 字节 66 ← 纯 ACK
33  2.8583  36974->6543  0x18  1408 字节   ← 数据
34  3.0232  6543->36974  0x10    0 字节 66 ← 纯 ACK
35  3.4658  36974->6543  0x18  1409 字节
36  3.6308  6543->36974  0x10    0 字节 66
```

延迟约 165 ms，是内核的 **delayed-ACK** 定时器（对端此刻无数据可捎带，
于是单独发一个 ACK）。

**这是 TCP 协议的固有行为，任何 TCP 连接——SSH、HTTPS、任意一条——都是
这个样子。它无法被消除，除非不用 TCP。**

### 四、结论与建议

* **不需要、也没有办法"修掉"这 66 字节包。** 它不携带任何隧道数据，
  长度是固定的协议常量，泄露不了任何信息；恰恰相反，它是所有 TCP 连接
  共有的形态，是最不具备指纹特征的一类包。
* 真正值得关心的是**带载荷的包**，而它们的长度已经被 padding 成功打散
  （见上表：27 帧中有 26 个不同的长度值）。

**以后要自己确认，请过滤掉纯 ACK 只看有数据的包：**

```bash
sudo tcpdump -i any -nn 'host <ip> and port 6543 and tcp[tcpflags] & tcp-push != 0'
```

或直接看长度分布，66 和 78（SACK ACK）都属于无载荷的确认包，可以排除。

### 五、本次实际的代码改动：让 padding 生效值在启动时可见

上一轮描述的"启动横幅打印 padding + 弱值告警"当时并未真正落盘（只在文档里
说了），这次补上：

* `config::report_padding(padding)` —— 两端启动时打印生效值
  * `padding = 0`：warn（明文长度直接暴露）
  * `0 < padding < MIN_USEFUL_PADDING(16)`：warn 并提示建议值
    （例如上一份样本的 8 会打印"only 9 possible lengths"）
  * 否则：info 打印 `0..=N random bytes per frame`
* 只在 TCP 模式打印（UDP 没有帧布局可填充）
* 新增 2 个测试：告警阈值边界、两端可以用不同上限

这样下次不用抓包，启动日志里就能直接核对两端是否一致。

## QUIC（UDP-in-TCP）响应慢 / LAG 感的修正

### 先定性：这是**延迟**问题，不是带宽问题

QUIC 报慢但测速又有数字，典型特征就是它**测到的 RTT 被抬高了**。QUIC 据此
保守退让，于是"不缺带宽却发不快"，体感是 LAG。所以这一轮全部改动都在削
延迟，没有一项是加吞吐 —— 有几项甚至会牺牲一点峰值吞吐。

### 根因一：`TCP_NOTSENT_LOWAT` 被窗口放大到 512 KiB（最大元凶）

上一版写成：

```rust
let lowat = (window / 8).clamp(64 * 1024, 512 * 1024);
```

你配 `tcp_window_mb = 32` → 32 MiB / 8 = 4 MiB → 卡到上限 **512 KiB**。

这个水位限制的是「已进内核、还没交给网卡」的字节数，是**纯排队延迟**：

| 实测速率 | 512 KiB 换成延迟 |
| --- | --- |
| 500 Mbit/s | 8 ms（上轮文档就是按这个算的，所以没警觉） |
| 100 Mbit/s | **41 ms** |
| 50 Mbit/s | **82 ms** |

**你实际跑不到 500 Mbps，吃到的是几十毫秒额外延迟。**

更根本的错误是「随窗口缩放」这个设计本身：

* **填满管道是拥塞窗口的职责**（BBR/CUBIC 决定多少可以*在途未确认*）
* **LOWAT 管的是另一回事** —— 内核里排队等发的字节，每一字节都是纯延迟
* 所以**放低水位不损失吞吐，只损失延迟**；调大它买不到带宽，只买延迟

而且它还有第二个后果：内核照单全收写入 → 我们自己的队列始终为空 →
`backlog` 信号失效 → **调度器看不出哪条子流在 stall**，无法绕开。

**修正**：改为固定的 **16 KiB**，不再随窗口缩放（100 Mbps 下约 1.3 ms）。

### 根因二：`TCP_CHANNEL_DEPTH = 1024`

1024 包 × 1500 B ≈ 1.5 MB → 100 Mbps 下 **122 ms 排队**。

LOWAT 大时它不积压（数据很快进 socket），但把 LOWAT 调小后背压就转移过来 ——
所以这项必须与根因一**一起改**，只改一个等于把延迟换个地方藏。

**修正**：**128**（约 190 KB，100 Mbps 下 15 ms）。附带好处：它是 `backlog`
的信号源，队列浅了 stall 才能被*及时*发现。

### 根因三：`BATCH_SPIN = 50 µs` 无条件等待

首包到达后进入补货循环 `timeout(50µs, recv)`，**即使没有第二个包也白等**。
QUIC 握手、ACK、小请求都是单包突发，每个都 +50 µs。

**修正**：新增 `Batcher` 自适应 —— 只有近期批次确实在填满时才等待。
一批收到 ≥2 个包 → 判定 busy → 下批继续等；一批只有 1 个 → 判定稀疏 →
下批立即发，零等待。两个方向都会自纠正，批量传输不受影响（首批之后每批都是满的）。

* 稀疏流量：延迟归零
* 批量传输：攒批收益不变

### 根因四：`UDP_ROTATE_EVERY = 16` 对单条 QUIC 流太长

上一轮修全局计数器后，这是真实的 per-flow 16 包。低速下 16 包可能横跨几十
毫秒，期间某条子流 stall，这 16 个包全卡住。

**修正**：**4**。理由是 QUIC 与 TCP 对乱序的容忍度完全不同 —— QUIC 有显式
packet number 和 ACK range，乱序是常态而非丢包信号；它受不了的是**时间上的
空档**（队头阻塞 → PTO → 窗口崩）。所以对 UDP 应该更早轮转。

### 根因五：无序流量缺 stall 绕开

无序流量原来用「取 backlog 最小，相同则按 hash 分散」。子流若只是**慢**
（拥塞但仍在排空），backlog 会长期维持在低值，于是它一直是"最小"、
一直被选中，QUIC 流的延迟就被最慢那条拖住。

**修正**：新增 `UNORDERED_SPILL_BACKLOG = 8`，超过即改投最空闲的一条。
阈值比有序流量（32）低，因为无序流量能承受由此产生的乱序。

### 改动汇总

| 项 | 原值 | 新值 | 作用 |
| --- | --- | --- | --- |
| `TCP_NOTSENT_LOWAT_BYTES` | `window/8` → 512 KiB | **16 KiB 固定** | 削掉最大一块排队延迟 |
| `TCP_CHANNEL_DEPTH` | 1024 | **128** | 削掉用户态队列延迟 |
| `BATCH_SPIN` | 无条件 50 µs | **自适应** | 稀疏流量零等待 |
| `UDP_ROTATE_EVERY` | 16 | **4** | 减少单 stall 影响的包数 |
| `UNORDERED_SPILL_BACKLOG` | 无 | **8** | 绕开慢子流 |

### 需要说明的权衡

削延迟通常会牺牲一点峰值吞吐 —— 管道里缓冲少了，突发吸收能力下降。若你
更看重跑分而不是体感，可把 `TCP_NOTSENT_LOWAT_BYTES` 调回 64~128 KiB，
`TCP_CHANNEL_DEPTH` 调回 256~512，观察两者哪个更符合需求。

### 验证建议

```bash
# 隧道内 ping 看延迟是否下降（最直观）
ping <对端隧道IP>
# QUIC 实际体感前，先看外层连接的 RTT 与队列
ss -ti '( sport = :8388 )'   # 看 rtt 与 cwnd
# QUIC 吞吐
iperf3 -c <对端IP> -u -b 300M
```

补充 6 个测试：`Batcher` 的稀疏/繁忙/空批三种状态，无序流量 spill 与轮转周期。

## 32 MiB 窗口下的稳定性修正：峰值 540、多数 200、均值 280

### 症状指向什么

「偶尔冲到 540，多数时候掉回 200，均值 280」不是带宽不够 —— 峰值证明链路能跑
540。这是**周期性坍缩**：内层 TCP 反复把窗口砍半。32 MiB 窗口下 `window / RTT`
早已不是瓶颈（66 ms 时约 4 Gbit/s），所以坍缩只能来自**丢包或乱序**。

### 根因一：轮转计数器是全局的（真 bug）

上一版让有序流量按段轮转，但 `spins` 是**一个**全局 `AtomicU32`：

```rust
let spin = rotation_epoch(self.spins.fetch_add(1, ...), hint.ordered);
```

每个包都让这个全局计数器 +1。于是 **N 条并发流时，任一条流的 epoch 前进速度是
单独运行时的 N 倍** —— 配置「每 64 个包换一次」，实际几乎是**每包都换**。

后果正是有序流量最怕的：连续乱序 → 重复 ACK → 虚假快速重传 → 窗口砍半 → 掉回
200 Mbps。而且**流越多越严重**，这直接解释了「开启子流反而更慢」—— 子流带来
更多可以选择的连接，全局计数器把所有流一起搅乱。

**修正**：新增 `SpinTable`，64 个独立计数器按 `flow_hash % 64` 分片，每条流只推进
自己的计数器。碰撞仅让两条流略快轮转，无害。

### 根因二：窗口够大时轮转是纯负担

轮转存在的唯一理由，是突破**单条子流**的 `window / RTT` 上限。现在窗口是
32 MiB：

| 配置 | 单流上限（66 ms RTT） |
| --- | --- |
| `tcp_window_mb = 4` | ~500 Mbit/s → **需要轮转** |
| `tcp_window_mb = 32` | ~4 Gbit/s → **轮转只剩代价** |

**所以默认改为 `TCP_ROTATE_EVERY = 0`（钉住）**：零乱序，上限由你配的窗口决定。
钉住不等于死板 —— 子流积压超过 `ORDERED_SPILL_BACKLOG (32)` 时仍会改投最空闲的
一条，所以真正的拥塞依然能绕开。

**新增 `tcp_rotate_every` 配置项**（CLI `--tcp-rotate-every`，JSON 同名字段），
默认 0。只有在窗口已无法再调大、而 `window / RTT` 仍是瓶颈时才设它（64 起步）。

```json
{ "transport": "tcp", "tcp_window_mb": 32, "tcp_rotate_every": 0 }
```

### 根因三：BBR 可能根本没生效

代码请求 BBR，但内核没加载 `tcp_bbr`、容器禁止切换、或 qdisc 不是 `fq` 时，
`setsockopt` **静默失败**，实际仍跑 CUBIC —— 一个丢段砍半窗口，正是这个波形。

**修正**：设置后用 `getsockopt(TCP_CONGESTION)` **读回实际值**，不是 BBR 就 `warn`：

```
WARN TCP congestion control is "cubic", not bbr: loss-based CC halves its
     window on a single dropped segment, which is exactly the 'peaks then
     falls back' pattern...
```

### 附带改进

* 启动横幅新增 `ordered flows : PINNED to one subflow (no reordering)`，
  不用猜当前是钉住还是轮转
* 新增测试：轮转默认钉住、`SpinTable` 按流隔离（`spin_table_is_per_flow`）
* `TCP_NOTSENT_LOWAT` 随窗口缩放（上一版已有），32 MiB 下取上限 512 KiB

### 达标 1000 Mbps 的硬性检查清单

按顺序确认，前三项任一不满足就到不了：

1. **窗口真的生效了** —— 看启动横幅；有窗口告警说明 `SO_*BUFFORCE` 没拿到
   `CAP_NET_ADMIN`，用 root 跑或按前文调 `rmem_max` / `wmem_max`。
   注意 `tcp_rmem[2]` / `tcp_wmem[2]`（默认 6 MiB / 4 MiB）也会封顶。
2. **BBR 真的生效** —— 看上面那条 warn；另用 `ss -ti` 确认出现 `bbr`，
   且 qdisc 是 `fq`（`tc qdisc show`）。BBR 配其他队列表现很差。
3. **RTT** —— `ss -ti` 读实际 RTT，按 `window / RTT` 核对目标是否物理可达。
   1000 Mbps 需要：10 ms → 1.2 MiB；66 ms → 8.3 MiB；180 ms → 22.5 MiB。
4. **丢包率** —— 单流在 30 ms RTT 下要到 1000 Mbps，Mathis 公式要求
   `p ≈ 1.5×10⁻⁷`，即约每 660 万个包才丢一个。**这条最苛刻**：路径上若有
   任何稳定丢包，单流不可能稳定维持 1000 Mbps，只能靠多子流分散风险。
5. **BBR 的 PROBE_RTT** —— BBR 每约 10 秒进入一次 PROBE_RTT（200 ms，
   cwnd 降到 4 个包）。这是协议固有行为，会造成短促周期性凹陷；
   若平均速率受影响明显，可考虑改用 `bbr2`/`bbr3`（新内核）对比。

### 关于「子流不叠加」

修正全局计数器后，多子流对**多条并发内层流**应当有叠加效果（按 hash 分散）。
但对**单条**内层流，钉住意味着只用一条子流 —— 这是换取零乱序的代价，
在窗口足够大时是划算的（上限已达 4 Gbit/s）。若确实要让单条流吃满多子流，
设 `tcp_rotate_every: 64`，接受一定的乱序。

## 单流（subflows=1）能否突破 500 Mbps？

### 直接答案：能，但有硬条件，且这个条件不由代码决定

单流下只有 **一个拥塞窗口**，因此存在一个无法绕过的不等式：

```
吞吐 ≤ window / RTT
```

这是协议级的上限 —— 加 worker、加批量、零拷贝、换 cipher 都**无法**突破，
它们减少的是每包开销，不是窗口。反解出 500 Mbps 所需的窗口：

| RTT | 500 Mbps 所需窗口 | 1 Gbps 所需窗口 | 默认 4 MiB 够吗 |
| --- | --- | --- | --- |
| 10 ms | 625 KiB | 1.2 MiB | 够（余量很大） |
| 30 ms | 1.9 MiB | 3.8 MiB | 够 |
| 66 ms | 4.1 MiB | 8.3 MiB | 临界 |
| 100 ms | 6.3 MiB | 12.5 MiB | **不够** |
| 180 ms | 11.3 MiB | 22.5 MiB | **不够** |

**所以：RTT ≤ 66 ms 时默认配置即可达标；RTT 更长必须调大窗口。**

### 第二个硬条件：丢包

单流没有任何冗余 —— 一个丢段就 stall 整条流。用 Mathis 公式估算 CUBIC：

```
rate ≈ MSS / (RTT × √p)
```

30 ms RTT 下要到 500 Mbps，需要 p ≈ 6×10⁻⁷（每 160 万个包才丢一个）。
**CUBIC 在单流高吞吐下几乎必然达不到**，所以 **BBR 是必需的，不是可选的**
（代码里已默认请求 BBR，但需内核支持且 qdisc 为 `fq`）。

### 第三个条件：单流还会把解密压到单核

入站按 shard 分片，而 shard 就是子流索引 —— `subflows=1` 意味着**所有入站包
都落到一个 worker**，加解密只用一核。好在 AEAD 在 x64 上每核可达数 GB/s，
500 Mbps 只占百分之几，不是瓶颈；但这是单流相比多流的一项真实退化。

### 为达标所做的改动

**1. 窗口可配置**（核心改动）

新增 `tcp_window_mb`（CLI `--tcp-window-mb`，JSON 同名字段），默认 4，
范围 1..=32，**越界直接报错而非静默截断**（被悄悄砍半的窗口会变成一个
说不清的吞吐天花板）。

```json
{ "transport": "tcp", "subflows": 1, "tcp_window_mb": 16 }
```

```bash
shadowvpn-client -c client.json -t tcp --subflows 1 --tcp-window-mb 16
```

配套 sysctl（窗口上限必须跟着放开，否则 `SO_*BUFFORCE` 也拿不到）：

```sh
sysctl -w net.core.rmem_max=33554432
sysctl -w net.core.wmem_max=33554432
sysctl -w net.ipv4.tcp_rmem='4096 1048576 33554432'
sysctl -w net.ipv4.tcp_wmem='4096 1048576 33554432'
```

**2. `TCP_NOTSENT_LOWAT` 随窗口缩放**

原来固定 512 KiB。现在取 `clamp(window/8, 64 KiB, 512 KiB)`：
窗口 1 MiB 时 512 KiB 会占半个管道，窗口 32 MiB 时又会白白闲置写端。

**3. 启动时打印单流天花板**

新增 `net::log_single_stream_ceiling()`，两端启动横幅输出：

```
tcp window     : 16 MiB per subflow; single-subflow ceiling
                 ~13421 Mbit/s at 10 ms RTT, ~4473 at 30 ms,
                 ~2033 at 66 ms, ~1342 at 100 ms
```

不用猜、不用抓包，直接看到当前窗口在各 RTT 下的上限。

**4. 新增测试**

`resolve_tcp_window` 的默认值、合法值、以及 0 / 超限 / 4096 均被拒绝。

### 建议的验证步骤

```bash
# 1. 先看启动横幅里的天花板行，确认窗口够
# 2. 用 ss 确认 BBR 与 RTT、cwnd 实际值
ss -ti '( sport = :8388 )'
# 3. 打流（单流也要 -P 1 才测的是单流上限；-P 8 测聚合）
iperf3 -c <对端隧道IP> -P 1
```

**如果 RTT 很大（>100 ms）又必须用单流**：把 `tcp_window_mb` 提到 16~32，
并按上面调 sysctl。仍不达标的话，说明瓶颈是丢包或 RTT 本身 —— 那时候唯一
有效的办法是增加 subflows（多窗口并行），单流在物理上做不到。

## 突破 TCP 模式单流 180 Mbps 天花板：有序流量改为「按段轮转」

### 为什么卡在 180 Mbps

之前的设计是：**内层 TCP 被钉死（pin）在一条子流上**。理由是 TCP 对乱序敏感——
三个重复 ACK 就触发快速重传并把窗口砍半，所以宁可不打散。

但这个理由掩盖了一个致命后果：

```
单条内层 TCP 连接的上限 = 一条子流的 window / RTT
```

**加多少条子流都没用——有序流量永远只用其中一条。** 4 MiB 窗口、180 ms 的路径：

```
4 MiB × 8 / 0.18 s ≈ 186 Mbit/s
```

与实测的 180 Mbps 几乎完全吻合。这也解释了此前的一个矛盾现象：
**UDP-in-TCP 加了子流有明显提升，TCP-in-TCP 没有** —— 因为 UDP 打散了，TCP 被钉住。

### 修正：内层 TCP 也轮转，但按「段」

新增 `TCP_ROTATE_EVERY = 64`（`src/transport.rs`）：

* 连续 64 个包留在同一条子流上（段内严格有序，重传计数器安静）
* 段与段之间才换条 —— 乱序被限制在段边界
* 1500 字节包下一段约 96 KB，500 Mbps 时约 1.5 ms，一个 RTT 内有几百次轮转，
  所有子流始终同时在飞

也就是说：轮转让一条内层连接能同时吃 **N 条子流的窗口**，而分段把代价（乱序）
压到最小。这是「要突破单流 window/RTT，就必须多用几条子流」的唯一解 —— 没有
两全其美的办法，只能在「单流窗口上限」和「少量乱序」之间选，现在这个权衡可以调。

`TCP_ROTATE_EVERY = 0` 即恢复原来的严格钉住（接受单子流上限）。

### 配套改动

* `rotation_epoch(counter, ordered)` —— 统一的轮转周期计算，**`0` 表示「永不轮转」
  而不是「每包轮转」**（后者会除零）。无序流量仍用 `UDP_ROTATE_EVERY = 16`
* `ORDERED_SPILL_BACKLOG = 32` —— 有序流量在子流积压超过 32 帧时，放弃当前段目标
  改投最空闲的一条。因为此时继续留在上面等于给整段都加延迟，移动反而是较小代价
* 客户端 `send_hint` 原来**每包取两次 `outbound` 读锁**（一次选子流、一次取 sender），
  合并为一次 —— 这是每包开销，4 个 worker 并发时锁竞争明显
* 服务端 `queue` 与客户端 `send_hint` 都改用 `rotation_epoch`，两端轮转节奏一致

### 新增 4 个测试

* `0` 周期不轮转（且不会除零）
* 有序比无序轮转慢得多
* **有序流在段内不换子流**（逐包验证 64 个包都落在同一条）
* 有序流在子流积压时会溢出

### 预期与调参

| 场景 | 修正前 | 修正后 |
| --- | --- | --- |
| 单条内层 TCP 流 | ~180 Mbps（单子流窗口） | 最多 N 条子流窗口之和 |
| 多条内层 TCP 流 | 已可分散 | 不变 |
| 内层 UDP | 已可分散 | 不变 |

4 子流下理论可达 `4 × 180 = 720 Mbps`，扣掉乱序与调度损耗，500 Mbps 是现实的。

**如果加了轮转后出现变慢**（说明路径上各子流 RTT 差异大于段时长，乱序严重）：
调大 `TCP_ROTATE_EVERY`（128 / 256），或设 `0` 回到钉住。

**先确认窗口是否真的生效**：启动日志若有窗口告警，说明 `SO_*BUFFORCE` 没拿到
`CAP_NET_ADMIN`，需以 root 运行或调 sysctl（见上文 TCP 接收窗口一节）。

## 新增 x64 Windows 编译配置（x86_64-pc-windows-msvc）

在 `.github/workflows/release.yml` 原有三个 Linux target 之外，新增一个独立的
`build-windows` job。

### 为什么是独立 job，而不是 matrix 里再加一行

三个地方全都不同，塞进同一个 matrix 只会让每一步都变成条件判断：

| | Linux job | Windows job |
| --- | --- | --- |
| runner | `ubuntu-22.04` | `windows-latest`（原生） |
| 工具链 | `cross`（Docker 提供 sysroot） | 直接 `cargo build` |
| shell | bash | pwsh |
| 归档 | `.tar.gz` | `.zip` |
| 产物 | `shadowvpn-server` | `shadowvpn-server.exe` |

**关键限制**：`cross` 无法构建 `-msvc` target —— 它需要 Microsoft 的链接器和
Windows SDK 头文件，这些只存在于 Windows 上。所以必须在 Windows runner 上原生
编译。（`x86_64-pc-windows-gnu` 可以经 mingw-w64 交叉编译，但 msvc 是 Rust 在
Windows 上的默认且测试最充分的 ABI。）

### 内容要点

* `TARGET: x86_64-pc-windows-msvc`，job 级 `env`，避免多处硬编码
* 版本号规则与 Linux 一致：tag 去掉 `v`，非 tag 用 `GITHUB_SHA` 前 7 位
* **二进制缺失直接报错退出**（`.exe` 必须存在），文档缺失则跳过 —— 与 Linux 一致
* sha256 文件用 `[System.IO.File]::WriteAllText` 写成 `<hash>  <name>` 加单个
  LF，与 `sha256sum` 输出格式一致，两种平台的校验方式相同
* `RUSTFLAGS: -C strip=symbols`，不需要 `+aes` —— `aes` crate 在 x86_64 上是
  **运行时**检测 AES-NI，与 x86_64 Linux 同理

### 平台相关代码已确认可编译

新增 Windows target 前核对了各处的 `cfg` 门控，非 Unix 路径都有 fallback：

* `net.rs::arm_tcp_reset` 是 `#[cfg(unix)]`；`tune_stream` / `tune_socket` 有
  `#[cfg(not(target_os = "linux"))]` 分支（只做普通缓冲区设置）
* `ConnAbort.fd`（`OwnedFd`）字段、`with_fd()`、`fire()` 里的 dup 逻辑全部
  `#[cfg(unix)]` 门控，且 accept 处有 `#[cfg(not(unix))]` 的 `ConnAbort::new()`
* `Cargo.toml` 已有 `[target.'cfg(windows)'.dependencies] windows-sys`（IP Helper
  API 策略路由）；`libc` 在 Windows 上可编译，调用点均已门控

**代价**：Windows 上 **FORCE RESET 退化为普通关闭**（发 FIN 而非 RST），因为
`SO_LINGER` 的 abortive close 用的是 Unix 的 fd 语义。反探测功能仅在
Linux/macOS 上完整生效。

### 运行时注意事项

* Windows 创建 TUN 适配器**需要管理员权限**，请以管理员身份运行
* 若启动时报找不到 `wintun.dll`，把它与 `.exe` 放在同一目录（可从 wintun.net 获取）

## 批量 I/O：摊薄每次 hand-off 的固定成本

### 先说清楚：批量能省什么、不能省什么

零拷贝消除了分配和拷贝，收益却很少，说明剩下的固定成本在别处。批量 I/O 针对的是
**通道 hand-off 与 reactor 往返**：

* 原来每包一次 `send` + 一次 `recv` ⇒ 每包两次原子操作 + 两次可能的任务唤醒
* 改成每批一次 ⇒ 同样的工作量被 8–32 个包摊薄

**但必须诚实**：TUN 设备 `read()` 一次只返回一个包，`writev` 会把多个 iovec 拼成
**一个**包——所以 **TUN 侧 syscall 数量无法通过批量减少**。socket 侧同理（除非用
`recvmmsg`/`sendmmsg`，tokio 未暴露）。本次收益来自 hand-off 与唤醒，不是 syscall。

### 新增 `src/batch.rs`

* `BATCH_MAX = 32` —— reader 一次攒多少包
* `BATCH_SPIN = 50 µs` —— 攒批窗口。有负载时瞬间填满；空闲时几乎立刻发出短批，
  不会因为等满一批而增加延迟
* `BATCH_RECV = 8` —— worker 一次 `recv_many` 取多少批
* `fan_out(slots, batch)` —— 按目标 slot 分组，一次 send 送一批，避免同一 worker
  被连续唤醒多次

### 攒批方式（关键设计）

**首包阻塞 await，其余用 `timeout(BATCH_SPIN)` 补货**：

```rust
let (n, peer, shard) = socket.recv_sharded(buf.as_mut_slice()).await?;  // 阻塞等首包
while batch.len() < BATCH_MAX {
    let mut extra = pool.take();
    let r = tokio::time::timeout(BATCH_SPIN, socket.recv_sharded(extra.as_mut_slice())).await;
    match r { Ok(Ok(..)) => batch.push(..), Ok(Err(e)) => return Err(e), Err(_) => break }
}
```

空转时没有额外延迟（首包一到就走补货循环，50 µs 内超时发出）；有负载时批量自然填满。

`timeout` 的结果必须先 `let` 绑定再 `match`——直接在 `match` 的 scrutinee 里
`.await` 会让 future 存活到整个 match 结束，从而**一直借用着 `extra`**，导致无法
把它 move 进 batch（E0505）。这是本次实现最容易踩的坑。

被取消的读不会丢数据：tokio 只有在非阻塞 `try_read` 已失败后才会注册 reactor
等待，取消只是撤销注册。

### worker 侧

`rx.recv_many(&mut queue, BATCH_RECV)` 一次唤醒取最多 8 批，然后
`for batch in queue.drain(..)` **按到达顺序**处理。

这里必须用 `drain(..)` 而不是 `while let Some(x) = queue.pop()`：`pop()` 从尾部取，
会把批次顺序**倒过来**，破坏包序。

### 改动的四条路径

| 位置 | 入站/出站 | 通道元素 |
| --- | --- | --- |
| server carrier→TUN | 入站 | `Vec<(SocketAddr, Buf)>` |
| server TUN→carrier | 出站 | `Vec<Buf>` |
| client TUN→net | 出站 | `Vec<Buf>` |
| client net→TUN | 入站 | `Vec<Buf>` |

按 shard（入站）或内层 5 元组 hash（出站）分组后 `fan_out` 分发，包序保持。

## 零拷贝重构：消除热路径上的每包堆分配

### 为什么做这个

`--workers` 调 1/2/4/8 都没有收益，说明瓶颈既不是并行度也不是 CPU 数，而是
**每个包固定要付的开销**。其中最贵的一笔是 `to_vec()`：数据面每个包都做一次
**堆分配 + memcpy**（入站拷贝一次，加解密时再分配一次 `Vec`，obfs 再分配一次）。

在 500 Mbit/s（约 45k pps 单向）下，这是每秒近 20 万次分配——分配器本身成为串行点，
且 GC 式的分配/释放让 cache 反复失效。这就是"两个核都没吃饱"却上不去的原因。

### 新增 `src/bufpool.rs`

定长缓冲池 `BufPool` + 句柄 `Buf`：

* `Buf` 内部 `Vec<u8>` 的 **len 恒等于 cap**（不缩容），另用独立的 `len` 字段记录
  本包有效前缀 —— 复用时**不做 memset**，只改一个整数
* `Buf::as_mut_slice()` 给 reader 用（全容量，供 `recv` 写入）；`Buf::as_mut()`
  给 NAT 就地改写用（仅有效部分）
* `set_len(n)` 在 `recv` 返回后标记有效长度
* `Deref<Target=[u8]>` 返回 `data[..len]`，所以 `Buf` 在绝大多数调用点可直接
  当作 `&[u8]` 使用，上层代码几乎不用改
* `Drop` 时归还池；超过容量上限（`high`）则丢弃，池不会无限增长

### crypto / obfs 增加 slice 语义与池化版本

* `seal_into` / `open_into`：写调用者给的 `&mut [u8]`，返回写入长度，不分配
* `encrypt_into` / `decrypt_into`：从池取 buffer，返回 `Buf`
* `QuicObfs::wrap_slice` / `wrap_into`，`Obfuscator::wrap_into`：同上
* 原 `encrypt_packet` / `decrypt_packet` / `wrap` 保留（委托给新实现），控制消息、
  keepalive 等低频路径与既有测试不受影响

### 数据面四处循环全部改为池化

| 位置 | 改动 |
| --- | --- |
| server carrier→TUN reader | `pool.take()` → `recv(b.as_mut_slice())` → `set_len` → 直送通道 |
| server TUN→carrier reader | 同上，`classify(&buf)`（借 Deref）|
| client TUN→net reader | 同上 |
| client net→TUN reader | 同上 |

通道类型从 `Vec<u8>` 改为 `Buf`（server 入站为 `(SocketAddr, Buf)`），
**包的所有权在通道里转移，不再有任何一次拷贝**。worker 侧 `decrypt_into` /
`encrypt_into` / `wrap_into` 全部走池。

出站缓冲单独一个池（`max_datagram_size + obfs::MAX_HEADER`），因为它要在满尺寸
IP 包之上再容纳 salt、tag 和 obfs 头。

### 预期

每包从"3–4 次堆分配 + 2 次 memcpy"降到"0 次分配 + 0 次拷贝"。这是本次所有优化里
**唯一直接削减每包固定成本**的一项，理论上收益最大。

### 仍未解决（剩下的每包开销）

* **每包一次 `read` syscall + 一次 `write` syscall** —— 池化省不掉，需要
  `readv`/`writev` 批量 I/O 才能摊薄
* **channel send/recv 的原子操作与唤醒** —— 数量级小得多

若本轮仍无收益，下一步就是批量 I/O（改动更大，需要通道传 `Vec<Buf>`）。

## 2 核 ARM 实测解读：一个核 100%，另一个 43%

### 这组数字说明什么

总用量约 1.43 核，而不是接近 2.0。说明**第二个核没吃饱**——不是"CPU 不够"，是
**并行度不足 + 负载不均**。

结合调度设计，最可能的原因是单条内层流被钉死：

* 上行（TUN→carrier）按内层 5 元组哈希分片，一条流恒定落一个 worker；
* 下行（carrier→TUN）按子流索引分片，而**有序流量（内层 TCP）被钉死单子流**，
  所以一条流的所有回包也只从一个子流回来 → 也是一个 worker。

结果：两个方向各只有少量 worker 真正忙，其余空转。iperf3 单流（`-P 1`）时最明显——
**再多 worker 也只用到一个**。请确认测试用的是 `-P 8`；若已经是多流而第二核仍只有
43%，再看下面的 cipher 因素。

### 新增：`--workers N`（便于实测定位）

```bash
shadowvpn-client -c client.json -t tcp --workers 4
```

```json
{ "transport": "tcp", "workers": 4 }
```

显式值原样生效（下限 1），不做二次猜测——这个参数就是用来量瓶颈在哪的。默认仍由
CPU 核数推导（`available_parallelism()` clamp 到 2..=8）。

**怎么用**：在 2 核上依次试 1 / 2 / 4 / 8。

* 吞吐基本不变 → 瓶颈不在 worker 数，而在串行读路径或 cipher；
* 吞吐明显上升 → 之前是并行度不足；
* 吞吐**下降** → 任务超订阅，切换开销反噬。

### 先做这个实验：`cipher: none` 对照

这是区分"CPU 花在加解密"还是"花在 I/O 与调度"的最快办法：

```bash
# 两端同时改为 none，同样跑 iperf3 -P 8
shadowvpn-server -l 0.0.0.0:8388 -t tcp -m none --tun-ip 10.9.0.1 --peer-ip 10.9.0.2
shadowvpn-client -s host:8388 -t tcp -m none --workers 2
```

* `none` 下能到 500 Mbps → 瓶颈是 AEAD，换 cipher 或接受更低目标；
* `none` 下仍只有约 100 Mbps → 瓶颈是 syscall / 串行读，加 worker 无用。

### ARM 上的 cipher 选择

`aarch64` 构建已开 `+aes,+neon`。但两者快慢取决于具体核心：

| 核心 | 建议 |
| --- | --- |
| Cortex-A53 / A55（多数廉价盒子、部分路由器）| `chacha20-poly1305` |
| Cortex-A72 / A76 及更高、Apple Silicon、Graviton | `aes-256-gcm`（PMULL 加速 GHASH）|

**实测两遍，别猜。** 同样的思路，在目标设备上编译比交叉编译更快：

```bash
RUSTFLAGS="-C target-cpu=native" cargo build --release
```

（`.cargo/config.toml` 里已有注释备好的一行；注意 `target-cpu=native` 的产物不跨机
可移植。）

### 关于 500 Mbps 这个目标，需要说实话

2 核 ARM 是很紧的约束。粗算（假设 1.5 GHz）：

```
500 Mbit/s ÷ (1400 B × 8) ≈ 44,600 pps（单向），双向约 89,000 pps
两核合计预算 ≈ 3e9 / 89e3 ≈ 33,000 cycles/包
```

而每包实际要花：AEAD 双向约 3,000–6,000 cycles、四次 syscall 约 12,000 cycles、
拷贝/哈希/调度约 5,000 cycles——合计约 20,000–23,000 cycles。

**理论上够，但余量很小**，任何一项超预期（更慢的核、更大的 pps、丢包重传）都会掉
下来。所以：

* `cipher: none` 或最轻 cipher 下，500 Mbps 有希望；
* 完整 AEAD 下，2 核 ARM 上更现实的预期是 200–350 Mbps；
* 若必须 500 Mbps 且要加密，换 4 核以上的机器比继续调代码更直接。

## "再加线程能不能提速" —— 不能，瓶颈不在这里

### 先澄清：线程早就开了

`#[tokio::main]` **默认就是多线程 runtime**（`flavor = "multi_thread"`，worker
threads = CPU 核数）。加上上一轮的 N 个 worker（`worker_count()`，2..=8），
AEAD / de-obfs 已经在多核上并行了。所以"再增加程序线程"不会带来可观收益——
线程已经够，问题在别处。

### 真正的天花板：单 fd 串行 I/O

阿姆达尔定律。无论后面有多少 worker，两个方向的**读**都各是一个任务：

* 服务端：`tun_to_udp` 的 reader 读 TUN；`udp_to_tun` 的 reader 读 carrier
* 客户端：`tun_to_net` 的 reader 读 TUN；`net_to_tun` 的 reader 读 carrier

TUN 和 carrier socket 各自只有**一个 fd，只能顺序读**。每包固定成本：

1. 一次 `read` syscall
2. 一次 `to_vec()` **堆分配** + memcpy
3. `classify()` 哈希
4. 一次 channel send

这条路径**无法并行**——它的吞吐上限就是整条链路的上限，后面的 worker 再多也喂不饱。
此外还有两个共享点：服务端每包一把全局 `std::sync::Mutex<Routing>`；所有 worker
写同一个 TUN fd，内核侧串行化。

### 量化

500 Mbit/s ÷ (1400 B × 8) ≈ **44,600 pps**，双向约 90,000 pps
⇒ 单 reader 每包预算约 **11 µs**。而一次 syscall + 一次堆分配就已接近这个量级。
所以这是硬天花板，不是参数没调好。

### 本轮实际做的改进：入口学习节流

服务端学习模式（默认）下，**每个入站包**都要在全局路由锁内走完整套：

```
resolve owner (node_for_ip4/ip6) → node_for_peer → learn() → get_mut → peers.contains()
```

其中 `peers.contains()` 是 O(n) 线性扫描，且整段是**写**操作——在 45k pps 下既吃一个核
的份额，又让多个 worker 反复争抢同一条 cache line。

但映射在流建立后就**不再变化**（子流在连接时确定）。所以改为定时重校验：

* 新增 `ClientEntry::learn_checked` 与 `Learned::touch()`
* 数据面热路径先调 `touch(src, now)`：命中且距上次完整校验 < `LEARN_REFRESH`
  (200 ms) 时，**只刷新 `last_seen`** 并跳过 owner 校验与 peer 扫描
* `maybe_learn()` 本身语义未变，控制消息路径与既有测试不受影响
* 最坏情况：一个真正的新 endpoint 被延迟最多 200 ms 采纳

### 若还要继续往上，方向是"减少每包固定开销"，不是"加线程"

1. **消除 `to_vec()`** —— 缓冲池化 / `bytes::Bytes`，去掉每包堆分配
2. **批量 I/O** —— TUN 侧 `readv`/`writev` 一次搬运多包，摊薄 syscall
3. **多队列 TUN** —— Linux `IFF_MULTI_QUEUE`，每个 fd 一条队列，读写才真能并行
   （需确认 tun-rs 2.8 是否暴露该能力）

前两项需要改通道传递的类型，第三项依赖库支持——都属于较大重构，建议先确认当前
实测离目标差多少再决定是否投入。

## TCP 随机长度填充（Padding）

### 需求

抓包发现客户端与服务端在握手阶段出现**固定长度**的 TCP 包，希望 TCP 模式加入随机
长度填充。

### 为什么固定长度是个问题

加密只掩盖**内容**，掩盖不了**长度**。而握手阶段尤其危险：keepalive、分配请求、DNS
查询各有其标志性的固定大小，于是被动观察者每次会话都在同样的位置看到同样几个长度值
——即使内容加密，这本身就是一个指纹。填充把每个长度打散到一个区间内，消除这个侧信道。

注意这是**混淆**而非**安全**手段：它不增加任何密码学强度，只是去掉长度侧信道。

### 帧格式

```text
padding 关闭： [ u16 payload_len ][ payload ]
padding 开启： [ u16 payload_len ][ u8 pad_len ][ payload ][ pad bytes ]
```

`payload_len` **只计载荷**，不含填充——这样 plausibility 检查（判断对端是否说了我们的
协议）仍然基于真实载荷长度，不受填充干扰。

**两种模式不互通**：开启填充会改变帧布局，两端必须一致（但上限可以不同，因为 pad_len
是每帧单独读的）。这和 `transport`、`cipher` 必须两端一致是同一类约束。

### 实现要点

1. **长度与内容都随机**
   填充长度每帧随机取 `0..=pad_max`；填充内容也随机生成。固定长度等于没做，固定内容
   则会被注意到的人直接剥离。

2. **上限受 u8 字段约束**
   `pad_len` 字段是单个 `u8`，所以最大 255。配置值超过就报 `ConfigError::Invalid`
   （而不是静默截断——静默截断会掩盖配置错误）。

3. **缓冲区按填充后的尺寸计算**
   新增 `max_tcp_wire_size(cipher, pad_max)`；读写缓冲必须按**线上帧**大小分配，否则
   一个填满的帧会被判为超长而丢弃。

4. **`TcpOptions` 聚合参数**
   `buf_len` / `validator` / `plausible` / `padding` 打包成一个结构，避免逐个传参
   （参数已经多到容易漏）。

5. **非 TCP 强制为 0**
   UDP 没有帧布局可填充，配置里写了也忽略。

### 配置

```json
{ "transport": "tcp", "padding": 64 }
```

```bash
shadowvpn-server -l 0.0.0.0:8388 -t tcp --padding 64 ...
shadowvpn-client -s host:8388 -t tcp --padding 64 ...
```

默认 `DEFAULT_PADDING_MAX = 64`；`0` 关闭。

### 开销

1400 字节的帧配 64 字节上限，带宽开销约 4%（填充长度均匀分布在 0..=64，均值 32）。
每帧多一次 `rand::rng()` 调用，可忽略。

### 测试

* 帧格式往返（开/关两种）
* 多帧连续解析时填充被完整跳过、不污染下一帧
* 填充长度确实在变化（而非固定）
* 填充长度不越界
* 空载荷 / 超长载荷被拒
* 传输截断时不产出伪造帧
* 配置：TCP 默认值、UDP 强制 0、显式值生效、越界报错

## 服务端 TCP 反探测：FORCE RESET

### 需求

服务端传输模式为 TCP 时，收到不属于本协议（端口扫描、HTTP/TLS 握手探测、错误 PSK）
的 TCP 包，应强制 RESET 而不是丢包了事。

### 为什么不能只丢包

丢包后连接仍然保持打开：扫描器能确认"这里有服务在监听"，并可继续向这个 socket
推送数据。RESET 则立刻关上门——连握手都完成不了。

### 实现

1. **`net::force_reset_fd()`**（unix）
   按序做两件事：
   - `SO_LINGER{l_onoff=1, l_linger=0}`：让随后的 `close()` 发 **RST** 而非 FIN。
     否则连接会停在 FIN_WAIT，对端看到的是"有序关闭"，仍可读出服务存在。
   - `shutdown(SHUT_RDWR)`：立刻结束连接。这会唤醒阻塞中的 `read` 使其返回 EOF，
     读循环随即退出并释放 socket——释放 socket 正是发出 RST 的那一步。

2. **`transport::ConnAbort`**
   accept 时为每个连接建立句柄：
   - `notify: Arc<Notify>` —— 唤醒读/写两个循环
   - `fd: Option<OwnedFd>` —— socket 的 `dup`。`setsockopt` 与 `shutdown` 作用于
     socket 本身而非描述符，所以 dup 出来的 fd 一样有效。

3. **读/写循环支持中止**
   读循环改为 `select! { next_frame, abort.notified() }`；写循环同样 select，
   且从 `outbound` map 中移除 sender 会让 `recv()` 返回 None。两条路都覆盖。
   中止信号用 `notify_waiters()`（唤醒当前等待者）+ `notify_one()`（留存一个
   permit 给正好在迭代中的循环），确保不丢。

4. **`Transport::force_reset(peer)`**
   先移除 outbound（停止向其发包），再 `fire()`。UDP 与客户端侧为 no-op。

5. **服务端触发点**（`bin/server.rs`）
   - obfs 解包失败 → 非本协议的封装
   - AEAD 认证失败 → 发送方不持有共享密钥

### 为什么不会误伤正常客户端

AEAD 认证失败在构造上就意味着"对方不持有共享密钥"。配置正确的客户端几乎不可能触发
（只会是链路位翻转，极罕见），因此立即 RESET 是安全的。

## 修正：服务端 TCP 收到非法包后仍未 RESET（真正的根因）

上一版把 force reset 挂在**数据面 processor** 上（obfs 解包失败 / AEAD 认证失败 →
reset）。逻辑没错，但**那两条路径永远走不到**，所以实测"仍然默默等到超时"。

### 为什么走不到

TCP 载波用 **2 字节大端长度前缀**定界。`FrameReader::next_frame()` 的内部逻辑是：
读前缀 → 得到 `len` → 一直 `read` 直到攒够 `len` 字节 → 才返回一帧给上层。

而探测包的首 2 字节会被**当成长度前缀误读**：

| 探测 | 首 2 字节 | 被解析成的 len | 实际发送字节 |
| --- | --- | --- | --- |
| `curl http://host:port/` | `"GE"` | **18245** | ~78 |
| TLS ClientHello | `0x16 0x03` | **5635** | ~300 |

于是 `next_frame()` 永远等不到那 18245 / 5635 字节，**卡在内部的 `read().await` 上**。
processor 收不到任何帧 → 自然不会触发 force_reset → 只能等 OS 超时。

这正是"服务端只是默默等待"的全部原因。

### 修正

1. **`FrameReader` 支持读超时**
   新增 `ReadDeadline` 策略，区分两种"等待"：
   - `Unverified`（首帧尚未通过校验）：**每次 read 都有上限**。静默连接 10s
     （`FIRST_FRAME_TIMEOUT`），已收到部分字节则收紧到 3s（`STALLED_FRAME_TIMEOUT`）。
   - `Verified`（已认证）：空闲是正常的（客户端在 keepalive 之间本来就不发东西），
     所以**只对"半截帧"设 3s 上限**，空闲不设限——否则会误杀正常客户端。
   超时返回 `NextFrame::Stalled`，不再无限阻塞。

2. **首帧内容校验（`Validator`）**
   光有超时还不够：若探测恰好凑够了自己谎报的长度（例如发 `len=4` 再发 4 字节垃圾），
   会组成一帧并交给 processor。所以在读循环里对**第一个帧**直接做校验：
   de-obfs → decrypt → 通过才算合法。失败立即 reset。
   只校验首帧——扫描器无法造出能认证通过的首帧，抓得住所有探测，又不给数据面每包
   加 AEAD 开销。
   `cipher=none` 时没有 AEAD 可依，改为形态校验：是 IP 包（`len>=20 && ip_src` 可解析）
   **或**是控制消息（`mesh::is_control`，keepalive/assign 不是 IP 包，却是客户端连上来
   发的第一件事——这一条漏了会把合法客户端首帧误杀）。

3. **两条路径都触发 reset**：`Stalled` 与首帧校验失败，都调 `abort.fire()`。

### 效果

| 探测方式 | 上一版 | 修正后 |
| --- | --- | --- |
| `curl`（"GE" → 18245 字节） | 挂起到 OS 超时 | **~3s 内 RST** |
| TLS ClientHello（5635 字节） | 挂起到 OS 超时 | **~3s 内 RST** |
| 连上什么都不发 | 挂起到 OS 超时 | **10s 内 RST** |
| 凑够长度的垃圾帧 | processor 兜底 reset | 首帧校验即 reset |

### 验证方法

```sh
# 服务端 TCP 模式运行后
time curl -v http://<server>:8388/      # 应在 3s 内 Connection reset by peer
openssl s_client -connect <server>:8388 # 同上
nc -v <server>:8388 < /dev/null         # 静默连接，10s 内 reset
```

服务端日志会出现 `tcp: peer did not produce a complete frame in time (partial
frame stalled), resetting` 或 `tcp: first frame failed validation, resetting`。

## 修正（第二轮）：发的是 FIN 不是 RST

上一轮修好了"探测包首 2 字节被当长度前缀 → 卡在 read 上"的问题，超时与校验都能触发
reset 了。但实测**发出的是正常关闭（FIN），不是强制重置（RST）**。

### 根因：`shutdown()` 本身就是"优雅关闭"

上一版的 `force_reset_fd()` 做了两步：

```rust
setsockopt(SO_LINGER, {l_onoff: 1, l_linger: 0});  // 让 close() 发 RST
shutdown(fd, SHUT_RDWR);                            // ← 问题在这里
```

`shutdown()` 是**有序**关闭：它立刻发出 **FIN**，连接进入 FIN_WAIT。到这一步，连接
已经在优雅关闭了，之后的 `close()`——无论有没有 SO_LINGER——都没有东西可以中止，
于是对端观察到的是一次**正常关闭**。

这正是"只是实现了 TCP 关闭连接"的全部原因。**SO_LINGER 和 shutdown 是互斥的两种
语义，不能一起用。**

### 修正

1. **删掉 `shutdown()`**，函数改名 `arm_tcp_reset()`，只负责设 `SO_LINGER`。
   RST 在 socket 最后一个 fd 被关闭时由内核发出——这才是正确的时序。

2. **`ConnAbort::fire()` 关闭我们持有的 dup fd**
   一个 socket 有多个 fd：`into_split()` 的两个半共享一个，加上我们 `dup()` 的那个。
   只有**最后一个** fd 关闭才真正 close socket → 才发 RST。
   所以 `fire()` 现在：设 SO_LINGER → `take()` 并 drop dup fd → notify 让两个循环
   drop 各自的半 → 引用归零 → close → **RST**。
   `fd` 改为 `Mutex<Option<OwnedFd>>` 以便 `take()`；加 `fired: AtomicBool` 防重复。

3. **超长帧即时判定（`plausible_frame_limit`）**
   除了等超时，现在还做**瞬时**判定：长度前缀声明超过合理上界即非法，立即 reset。
   上界由 MTU 推导（`mtu + 512`），不是硬编码——MTU 大的隧道本来就会产生大帧，
   写死一个值会误杀。客户端传 `MAX_TCP_FRAME`（等于不限制，它信任自己拨的服务端）。

| 探测 | 首 2 字节 | 被解析的 len | MTU 1500 时上界 2012 | 结果 |
| --- | --- | --- | --- | --- |
| `curl` | `"GE"` | 18245 | 超出 | **立即 RST** |
| TLS ClientHello | `0x16 0x03` | 5635 | 超出 | **立即 RST** |
| SSH banner | `"SS"` | 21331 | 超出 | **立即 RST** |
| 连上后不发数据 | — | — | — | 10s 内 RST |
| 发了数据但凑不满一帧 | — | 合法长度 | 未超 | 3s 内 RST |

### 覆盖的握手失败路径

连接被 accept 后，以下任一情况都会 **RST**（不是 FIN）：

1. 长度前缀声明超过合理上界 → 立即
2. 首帧未通过校验（de-obfs → decrypt 失败；`cipher=none` 时形态检查失败）→ 立即
3. 收到部分字节但帧迟迟不完整 → 3s（`STALLED_FRAME_TIMEOUT`）
4. 连接后完全不发数据 → 10s（`FIRST_FRAME_TIMEOUT`）
5. 已认证连接后续帧解包/认证失败（processor 路径）→ 立即

### 如何确认发出的是 RST 而非 FIN

```sh
# 客户端侧抓包
sudo tcpdump -i any -nn 'host <server-ip> and port 8388'
# 另开终端
curl -v http://<server-ip>:8388/
```

应看到服务端回 `Flags [R.]` 或 `[R]`（RST），**而不是** `[F.]`（FIN）。
`curl` 侧报错应为 `Connection reset by peer`，而非 `Connection closed`。

## 修正（第三轮）：服务端仍会发出 FIN+ACK

抓包确认 RST 已经发出，但**同一次连接里还夹着一个 FIN+ACK**。期望是：握手失败的连接
只发 RST，绝不发 FIN。

### 根因：`into_split()` 的写半在 drop 时走优雅关闭

上一版已经把 `shutdown()` 从 `arm_tcp_reset()` 里删掉了，我们自己的代码不再发 FIN。
但 FIN 还有另一个来源，来自 tokio 而不是我们：

```rust
let (reader, writer) = stream.into_split();   // OwnedReadHalf / OwnedWriteHalf
```

`OwnedWriteHalf` 的销毁路径**不受我们控制**——它会走一次有序 `shutdown()`，也就是
发 FIN。于是时序变成：

1. 写半被 drop → `shutdown()` → **服务端发出 FIN+ACK**
2. 之后所有 fd 归零 → `close()`，此时 SO_LINGER 已设 → **服务端发出 RST**

抓包里 RST 与 FIN+ACK 同时出现，正是这两步叠加的结果。

### 修正：不再 `into_split()`，改用 `Arc<TcpStream>` 共享同一个 socket

新增 `SharedRead` / `SharedWrite`：各持一个 `Arc<TcpStream>`，用 `try_read` /
`try_write` 配合 `poll_read_ready` / `poll_write_ready` 实现 `AsyncRead` /
`AsyncWrite`。读写两个任务共享同一个 socket，但**没有任何人持有"写半"这种会在
销毁时 shutdown 的对象**。

于是销毁路径只剩一种：

* 最后一个 `Arc<TcpStream>` 被 drop → tokio 直接 `close(fd)`（tokio 的 `TcpStream`
  销毁只关 fd，不调 shutdown）
* 若此时 SO_LINGER 已设（force-reset 场景）→ 内核发 **RST**，且**不会有 FIN**
* 若未设（正常客户端断开）→ 一次普通的 FIN 关闭，合法连接行为不变

另外把 `AsyncWrite::poll_shutdown` 显式写成**空操作**并注明原因：半关闭只会重新引入
FIN，隧道也从不要求半关闭。

### 为什么这比"想办法阻止写半 drop"更可靠

阻止 drop 需要依赖 tokio 内部实现细节（写半到底会不会 shutdown、有没有 `forget()`
之类的逃生口），版本一变就失效。而"根本不产生写半"是结构上的保证，与 tokio 内部
行为无关。

### 复验

```sh
sudo tcpdump -i any -nn 'host <server-ip> and port 8388'
curl -v http://<server-ip>:8388/
```

该连接上服务端应**只有** `[R]` / `[R.]`，**不应出现** `[F.]` / `[F]`。
若仍有 FIN，请确认抓的是被 reset 的那条连接（curl 可能因重试而新建连接）。

## 编译时开启硬件 AES

引用说明："To use AES-GCM at full speed on ARM, build with the crypto features
enabled, e.g. `RUSTFLAGS="-C target-feature=+aes,+neon"`"。

**x86_64 不需要**：`aes` crate 在 x86 上是**运行时**检测 AES-NI，可移植构建在支持的
CPU 上仍会用到它（本机编译可用 `-C target-cpu=native`）。

**aarch64 必须开启**：没有运行时分发，ARMv8 crypto 指令只有在编译时开启 `+aes`
才会被生成；否则退回软件查表实现，慢数倍。在路由器级 ARM 核上，这是能否跑满链路的
差别。

已做的两处配置：

1. **`.cargo/config.toml`**
   ```toml
   [target.aarch64-unknown-linux-musl]
   rustflags = ["-C", "target-feature=+aes,+neon"]
   ```
   本地 / cross 构建自动生效。

2. **`.github/workflows/release.yml`**
   矩阵每个目标带 `rustflags` 字段；注意 **RUSTFLAGS 环境变量会覆盖 config.toml
   的 rustflags**，所以 CI 里必须重复写：
   ```yaml
   RUSTFLAGS: -C strip=symbols ${{ matrix.rustflags }}
   ```

### 重要前提：确认硬件支持

AES 是 ARMv8-A 的**可选**扩展。开启 `+aes` 后，在没有该扩展的核上会 **SIGILL**。

```sh
grep -m1 -o 'aes' /proc/cpuinfo
```

自 Cortex-A53/A57 起的主流核（Pi 3/4、多数路由器、Apple Silicon、Graviton）都具备。
若有目标设备不支持，去掉 `+aes`、保留 `+neon`，或单独出一个可移植构建。

**armv7 保持默认**：32 位 ARM 的 crypto 支持非常不统一，风险高于收益。若确认所有
目标设备都支持，可自行加 `-C target-feature=+aes,+neon`。

## 验证状态

本次交付在未安装 Rust 工具链、且无法联网拉取 crates 的环境中完成，**未做真实 `cargo build` 编译验证**；已通过括号配平自检与逐处静态审查。请先在 x64 宿主执行 `cargo build --release` 与 `cargo test` 跑通，再做交叉编译。
