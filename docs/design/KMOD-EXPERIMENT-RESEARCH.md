# 外挂内核模块（`.ko`）纯内存可逆加速实验：离线 ABI 调研与架构方案

> **文档状态**：前期离线逆向与架构论证留档（对应 [`docs/ROADMAP.md`](../ROADMAP.md) 第 4 节远期高阶实验路线）。**当前阶段暂不开工**，不改变 ZTEPlus 零刷机定位，亦不向稳定主线引入任何内核态依赖。
>
> **验证边界**：本文全部结构体偏移、内核开关与工具链参数均来自对本地归档原厂固件的 100% 离线只读分析，尚未在真机执行 `/proc/kallsyms` 导出核验或 `insmod` 加载测试。

---

## 1. 定位与不可逾越的安全红线

1. **纯内存可逆，零刷机**：所有实验 `.ko` 仅通过运行时 `insmod` 加载到内存，断电重启即恢复原厂状态；**绝不修改**原厂只读内核/根文件系统 MTD 分区，**绝不破坏**原厂 Wi-Fi 驱动与 FFE/NPU 硬件转发。
2. **明确排除的高风险方向**：
   - 原厂全系内核均裁剪了 `CONFIG_SWAP`，**不规划** `zram` / swap 模块；
   - **不规划**利用 `.ko` 动态切分未分配 MTD 闪存或修改 BBT；
   - **不将 `.ko` 耦合进 `zteplus` 主程序**，未来若落地仅作为独立可选实验插件（`.rpkg`）分发，严格受 `/Plugin ≥ 2.50 MiB` 空间底线约束。
3. **合规纯净**：实验范围聚焦家庭路由通用网络与性能增强（如内核态 WireGuard 隧道加速、`ip_set` 高效地址集合匹配、队列调度与拥塞控制实验）；涉及透明代理数据面的模块仅作为独立社区/实验参考能力评估，不随稳定主线捆绑第三方代理核心。

---

## 2. 离线调研核心突破：原厂 `lan_test.ko` DWARF 与编译基线

在离线核查 6 个已归档 `5.4.196` 机型固件（`SR7110`、`SR7310`、`SR6110`、`SR1010`、`SR7410 7B4`、`SR7410 8B4`）以及 `SR7011`（`6.1.33`）后，获得关键发现：

- **全部 6 个 `5.4.196` 归档固件的 `kmodule/lib/modules/lan_test.ko`（约 500 KB）均未剥离调试信息**，完整保留 14 个 DWARF 段与 **596 个内核核心结构体的精确大小、成员名与逐字段偏移**。
- 这意味着无需解密原厂内核镜像、也无需靠反汇编盲猜结构体偏移：直接基于上游 Linux `5.4.196` 源码树 + 补齐中兴结构体差异 + 各机型自带 `etc/autokernelconf` 即可复原精确头文件，并在编译期做自动 DWARF 偏移断言门禁。
- **对照样本 `SR7011`（巡天 BE3600 Pro，Linux `6.1.33` / GCC `13.1.0`）**：`lan_test.ko` 已剥离 DWARF（24 KB），且内核启用了 `CONFIG_MODULE_SIG=y`（未开启 `CONFIG_MODULE_SIG_FORCE`）。维持路线图策略——Phase 1 聚焦 `5.4.196` 旗舰家族，`6.1.33` 后续按需单独评估。

### 2.1 `5.4.196` 家族统一工具链与内核 ABI 基线

从 6 个 `5.4.196` 样本的 `.modinfo`、`DW_AT_producer` 与 `etc/autokernelconf` 提取的共同基线：

- **`vermagic`**：`5.4.196 SMP mod_unload aarch64`
- **原厂编译器**：`GCC: (Buildroot 2017.05) 5.3.1 20160412`
- **原厂编译参数（`DW_AT_producer` 原文）**：
  ```text
  -mlittle-endian -mgeneral-regs-only -mabi=lp64 -march=armv8-a -Os -std=gnu90
  -fno-strict-aliasing -fno-common -fshort-wchar -fno-PIE
  -fno-asynchronous-unwind-tables -fno-delete-null-pointer-checks
  -fstack-protector-strong -fno-omit-frame-pointer -fno-optimize-sibling-calls
  -fno-strict-overflow -fno-merge-all-constants -fmerge-constants
  -fstack-check=no -fconserve-stack --param allow-store-data-races=0
  ```
- **栈保护与重定位**：使用全局符号 `__stack_chk_guard` / `__stack_chk_fail`（非 ARM64 sysreg 栈保护）；启用 `CONFIG_ARM64_MODULE_PLTS=y`、`CONFIG_MODULES_USE_ELF_RELA=y`、`CONFIG_STRICT_MODULE_RWX=y`。
- **关键内核开关（6 个 `5.4.196` 样本均为 `=y`）**：
  - 硬件与调试：`CONFIG_KERNEL_MODE_NEON=y`、`CONFIG_ARM64_CRYPTO=y`、`CONFIG_ARM64_4K_PAGES=y`、`CONFIG_ARM64_VA_BITS=39`、`CONFIG_PREEMPT_VOLUNTARY=y`、`CONFIG_KALLSYMS=y`、`CONFIG_KALLSYMS_ALL=y`。
  - 未开启的门禁/干扰项：`MODVERSIONS`、`MODULE_SIG`、`FTRACE`、`KASAN`、`RANDOMIZE_BASE`、`DEBUG_SPINLOCK`、`DEBUG_MUTEXES` 均为 `is not set`。
  - 已内置的关键网络子系统：`CONFIG_NET_UDP_TUNNEL=y`、`CONFIG_DST_CACHE=y`、`CONFIG_IPV6=y`、`CONFIG_IP_MULTIPLE_TABLES=y`、`CONFIG_IPV6_MULTIPLE_TABLES=y`、`CONFIG_NETFILTER_NETLINK=y`、`CONFIG_NF_DEFRAG_IPV4=y`、`CONFIG_NF_DEFRAG_IPV6=y`、`CONFIG_NETFILTER_XTABLES=y`、`CONFIG_IP_NF_MANGLE=y`、`CONFIG_IP6_NF_MANGLE=y`、`CONFIG_IP6_NF_NAT=y`、`CONFIG_IFB=y`、`CONFIG_NET_CLS_ACT=y`、`CONFIG_NET_ACT_MIRRED=y`。

---

## 3. 中兴 `5.4.196` 内核结构体魔改清单与 4 大 ABI 家族

离线 DWARF 比对显示，**直接使用上游 Linux `5.4.196` 头文件编译的 `.ko` 若访问布局不一致的结构体，高度可能引发内存越界或 Kernel Panic**；而且即使 6 款固件 `vermagic` 完全一致，内部仍因中兴补丁版本与 `CONFIG_*` 开关差异分裂出 **4 个不可混用的 ABI 家族**。

### 3.1 跨 6 个归档样本的核心结构体大小矩阵（字节）

| 结构体 | `SR7110` (`4B8`) | `SR7310` (`4B8`) | `SR6110` (`5B7`) | `SR1010` (`2B7`) | `SR7410` (`8B4`) | `SR7410` (`7B4`) | 差异根因 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`sk_buff`** | 328 | 328 | 328 | 328 | 328 | **320** | `7B4` 缺失 `ffe_flags` 与 `skb_indev`（后半段前移 4/8 B） |
| **`sock_common`** | 144 | 144 | 144 | 144 | 144 | 144 | 较上游 +8 B（新增 `skc_permit_port`） |
| **`sock`** | 808 | 808 | 808 | 808 | 808 | 808 | 较上游 +72 B（含 `sock_common` +8 B 及 FFE `sk_lst_*` +64 B） |
| **`net_device`** | 2176 | 2176 | 2176 | 2176 | 2176 | 2176 | 全系一致，较上游新增 `ext_flags`、`qc_list`、`threaded` 与无条件 `ieee80211_ptr` |
| **`net`** | 4032 | 4032 | 4032 | 4032\* | 4032\* | 4032\* | **总大小相同但内部偏移不同**：`SR1010`/`SR7410` 开启 `CONFIG_KEYS=y` 令 `user_ns` 至 `mib` 后移 +8 B |
| **`netns_mib`** | 104 | 104 | 104 | 104 | **112** | 104 | `SR7410 8B4` 开启 `CONFIG_XFRM_STATISTICS=y` |
| **`task_struct`** | 3200 | 3200 | **3264** | **3264** | **3264** | **3264** | `RT_GROUP_SCHED` / `CFS_BANDWIDTH` / `CGROUP_PIDS` / `SECCOMP` 差异，`nsproxy` 出现 `1472` / `1496` / `1504` 三种偏移 |
| **`cred`** | 120 | 120 | 120 | **160** | **160** | **160** | `CONFIG_KEYS=y` |
| **`user_namespace`** | 464 | 464 | 464 | **528** | **528** | **528** | `CONFIG_KEYS=y` |

### 3.2 已验证的中兴魔改字段与精确字节偏移（供补丁头文件复用）

1. **`struct sk_buff`（`SR7110`/`SR7310`/`SR6110`/`SR1010`/`SR7410_8B4` = `328 B`；`SR7410_7B4` = `320 B`）**
   - `+24 (0x18)`：`void *ffe_flow`（新增 +8 B）
   - `+48 (0x30)`：`char cb[96]`（上游为 `char cb[48]`，**翻倍 +48 B**）
   - `+168 (0xa8)`：`len`（较上游 `+112` 后移 +56 B），`+172 data_len`，`+176 mac_len`，`+178 hdr_len`
   - `+187..195`：`is_rst:1`、`upload_flags:1`、`ffe_flags:1`、`cpu_id:4`、`ffe_index:4`、`+192 skb_indev`（**`SR7410_7B4` 无 `ffe_flags` 与 `skb_indev`**）
   - `+196..197`：`SR7410_8B4` 在既有填充位中新增 5 个 1-bit 标志（`fast_forwarded`、`fast_xmit`、`is_from_recycler`、`fast_recycled`、`recycled_for_ds`），**未改变任何既有字段偏移**
   - `+220 (0xdc)`：`zx_vlan_proto`、`+222 zx_vlan_tci`（`7B4` 为 `+216/+218`）
   - `+244 (0xf4)`：`permit_port`（`7B4` 为 `+240`）；`+248 protocol`，`+250 transport_header`，`+252 network_header`，`+254 mac_header`
   - `+256..283`：`appid`、`+260 dynqos_priority`、`+264 pdt_info`、`+276 zx_flags`、`+280 bp`（`7B4` 均 `-4 B`）
   - 尾部核心指针：`+284 tail`、`+288 end`、`+296 head`、`+304 data`、`+312 truesize`、`+316 users`、`+320 extensions`（`7B4` 为 `+280 tail`、`+284 end`、`+288 head`、`+296 data`、`+304 truesize`、`+308 users`、`+312 extensions`）

2. **`struct sock_common`（`144 B`）与 `struct sock`（`808 B`，6 样本全一致）**
   - `sock_common`：`+96 (0x60)` 新增 `__u32 skc_permit_port`（对齐后 +8 B）。
   - `sock`：`+144 sk_lock`、`+216 sk_receive_queue`、`+240 sk_backlog`、`+276 sk_rcvbuf`；随后在 **`+312..375` 插入 64 B 中兴 FFE 窗口控制字段**：
     - `+312 sk_lst_flags`、`+320 lst_set_ffe_jiffies`、`+328 ffe_driver_rcv_len`、`+332 lst_t_recv_wnd`、`+336 lst_last_ack_seq`、`+340 lst_recv_bytes`、`+344 lst_winctl_pkglen`、`+348 lst_last_add_win_seq`、`+352 lst_ack_jiffies`、`+360 lst_ack_cnt[2]`、`+368 lst_start_seq`
   - 后续关键偏移：`+396 sk_sndbuf`、`+432 sk_write_queue`、`+480 sk_timer`、`+600 __sk_flags_offset/sk_protocol/sk_type`、`+712 sk_user_data`、`+768 sk_backlog_rcv`、`+776 sk_destruct`。
   - **重要推论**：凡嵌套 `struct sock` 的结构体（`inet_sock`、`inet_connection_sock`、`tcp_sock`、`udp_sock`）全部自动后移 `+72 B`。

3. **`struct net_device`（`2176 B`，6 样本全一致）**
   - `+264 ifindex`、`+504 netdev_ops`、`+544 flags`、`+548 priv_flags`、**`+552 ext_flags`（新增 +4 B）**、`+564 mtu`、`+619 addr_len`
   - **`+784 ieee80211_ptr`**（全系无条件保留）、`+808 dev_addr`、**`+888 qc_list`（新增 +8 B）**、`+896 broadcast`、`+976 qdisc`、`+1232 reg_state`、`+1248 nd_net`、`+2048 rtnl_link_ops`、**`+2168 threaded:1`（新增位域）**。

4. **`struct net`（总长均为 `4032 B`，但内部偏移分两档！）**
   - `SR7110` / `SR7310` / `SR6110`（无 `CONFIG_KEYS`）：`user_ns=+72`、`dev_base_head=+136`、`rtnl=+264`、`genl_sock=+272`、`loopback_dev=+312`、`core=+336`、`mib=+368`、`packet=+472`、`unx=+512`、`ipv4=+576`、`ipv6=+1472`、`xt=+2520`、`ct=+2760`、`gen=+3112`、`xfrm=+3136`。
   - `SR1010` / `SR7410_7B4` / `SR7410_8B4`（有 `CONFIG_KEYS=y`）：`+72` 多出 `key_domain`，导致 `user_ns=+80`、`dev_base_head=+144`、`rtnl=+272`、`genl_sock=+280`、`loopback_dev=+320`、`core=+344`、`mib=+376`；其中 `SR7410_8B4` 因 `netns_mib=112 B` 令 `packet=+488`/`unx=+528`（`SR1010`/`SR7410_7B4` 为 `+480/+520`），缓存行对齐后 `ipv4=+576` 起重新对齐。
   - **警示**：若将 `SR7110` 编译的 `wireguard.ko` 加载到 `SR7410`/`SR1010`，读取 `net->genl_sock` 或 `net->loopback_dev` 会偏移错位 8 字节，直接触发崩溃。

5. **确认零中兴魔改（6 样本全一致）的核心结构体**
   - `module`（768 B）、`net_device_ops`（544 B）、`rtnl_link_ops`（200 B）、`Qdisc`（320 B）、`Qdisc_ops`（176 B）、`dst_entry`（112 B）、`rtable`（176 B）、`rt6_info`（232 B）、`skb_shared_info`（320 B）、`nf_hook_ops`（40 B）、`nf_hook_state`（48 B）、`netns_ipv4`（896 B）、`netns_ipv6`（768 B）、`netns_xt`（240 B）、`netns_ct`（280 B）、`percpu_counter`（40 B）。

### 3.3 `5.4.196` 4 大 ABI 家族划分与构建策略

`struct net` 与 `task_struct` 的差异完全由各机型原厂 `etc/autokernelconf` 驱动。因此只需维护 **1 套共享的中兴源码头文件补丁**（含 1 个开关区分 `sk_buff` 328 B / 320 B）+ **各家族各自的 `autokernelconf`**，即可自动构建并校验全部 4 个家族：

| ABI 家族 | 涵盖机型与固件 | `sk_buff` | `struct net` (`genl_sock`) | `task_struct` (`nsproxy`) | 备注 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **家族 A（首发主力）** | `SR7100` (BE5100, 待真机探针确认) / `SR7110` (BE5100 Pro+) / `SR7310` (BE6800 Pro+) `4B8` | 328 B | `+272` | 3200 B (`+1472`) | 596 结构体 100% 一致，首发压测目标 |
| **家族 B** | `SR6110` (AX3000 Pro+ `5B7`) | 328 B | `+272` | 3264 B (`+1496`) | 256M Lite 机型，需兼顾内存预算 |
| **家族 C** | `SR1010` (星云 MAX `2B7`) / `SR7410` (BE7200 Pro+ `8B4`) | 328 B | `+280` | 3264 B (`+1504`) | `SR7410 8B4` 仅 `netns_mib` 多 8 B（可按需拆 C1/C2） |
| **家族 D** | `SR7410` (BE7200 Pro+ `7B4`) | **320 B** | `+280` | 3264 B (`+1504`) | **严禁**与 328 B 家族混装 |

---

## 4. 4 个候选 `.ko` 模块逐项可行性与 ROI 评估

| 优先级 | 候选模块 | 预计 `.xz` 体积 | 内核前提满足度 | 用户态依赖评估 | 综合评估与待核项 |
| :---: | :--- | :---: | :---: | :--- | :--- |
| **T0（冒烟）** | `hello_zteplus.ko` + `sch_fq.ko` | `~2 KB` + `~10 KB` | **100%**（`module`/`Qdisc`/`Qdisc_ops`/`sk_buff` DWARF 全已知） | 零缺口（原厂 `tc` 已含基础调度支持，可先验证加载/卸载） | 最佳工具链探路靶机，用于验证交叉编译、重定位、`__stack_chk_guard` 与 `insmod`/`rmmod` 零污染 |
| **#1（最推荐主力）** | **`wireguard.ko`**（`wireguard-linux-compat`） | **`~50–70 KB`** | **100% 全部内置**：`NET_UDP_TUNNEL=y`、`DST_CACHE=y`、`IPV6=y`、`KERNEL_MODE_NEON=y`、`genetlink`/`rtnetlink` 齐全 | **零外部二进制缺口**：自带 ARM64 NEON Zinc 密码学（不依赖内核缺失的 ChaCha20/Poly1305）；现有官方插件 `zteplus-plugin-wireguard` 仅需补 ~150 行纯 Go `rtnetlink`/`genetlink` 后端，检测到 `wireguard.ko` 优先走内核态、否则无缝回落 `wireguard-go` | **投入产出比最高**：触及的核心结构体全部 100% 有 DWARF 实锤；预期较 `wireguard-go` 提升 3–5× 吞吐并节省 ~10–15 MiB 内存，且纯净合规 |
| **#2（规则提速）** | **`ip_set.ko` + `xt_set.ko`** | `~35–50 KB` | **95%**：`NETFILTER_NETLINK=y` 已内置；`xt_match`/`xt_target`/`xt_action_param` 不在 `lan_test.ko` DWARF 中 | **意外优势**：原厂 `kmodule/bin/iptables` 与 `ip6tables` **已内置编译 `libxt_set` / `libxt_SET`**（支持 `--match-set`、`--add-set`、`--del-set`、`--exist`、`--timeout`）；集合管理可由 Go netlink 完成，免额外 `ipset` 二进制 | 适合大规模 IP 规则由 O(N) 降为 O(1) 哈希；开工前需反汇编原厂 `xdpi.ko` 确认 `xt_match`/`xt_target` 无魔改（鉴于 `netns_xt` 0 改动，风险较低） |
| **#3（按需实验）** | **`xt_TPROXY.ko` + `xt_socket.ko`**（含 `nf_tproxy_ipv4/6`、`nf_socket_ipv4/6`） | `~25–35 KB` | **95%**：`NF_DEFRAG_IPV4/6=y`、`IP(6)_MULTIPLE_TABLES=y`、`IP(6)_NF_MANGLE=y` 全内置；同上待确认 `xt_target`/`xt_match` | 原厂 `iptables v1.4.x` **未编译 `libxt_TPROXY` / `libxt_socket`**，需用户态插件自带静态扩展或通过 Go `IPT_SO_SET_REPLACE` 下发规则 | 属透明代理底层数据面能力，适合作为独立可选社区/实验扩展，与 ZTEPlus 稳定主线保持解耦 |
| **补充评估** | **`tcp_bbr.ko`** | `< 8 KB` | **待核 1 项**：`lan_test.ko` 不含 `tcp_sock`，且原厂配置开启 `CONFIG_CSPKERNEL_TCP_DROP_TEST=y`，需先确认 `tcp_sock` 未追加私有字段 | 零缺口（通过 `/proc/sys/net/ipv4/tcp_congestion_control` 切换） | **实效边界明确**：BBR 仅加速路由器本机终结的 TCP（插件回源、隧道控制面、下载），对 LAN→WAN 走 FFE 硬件转发的普通终端流量无效，仅宜作轻度附加实验 |

---

## 5. 四重安全护栏：防“重启死循环”与编译期零猜测门禁

1. **编译期 DWARF 偏移断言门禁**
   - 构建脚本对每个 ABI 家族的产出 `.ko` 自动执行 `llvm-dwarfdump`，逐项比对其中引用的关键结构体大小与字段偏移（`sk_buff`、`sock`、`net_device`、`net`、`Qdisc`、`rtnl_link_ops`、`dst_entry` 等）与归档 `lan_test.ko` 基线；**任意字段差 1 字节立即构建失败**。
2. **加载前 ABI 指纹强校验（防跨家族混装与 OTA 偏移漂移）**
   - 加载器执行 `insmod` 前必须同时核验：`uname -r == 5.4.196` + 机型板号白名单 + 设备本地 `/etc/autokernelconf`（或 `/kmodule/lib/modules/lan_test.ko`）的 SHA-256 指纹。
   - 若未来原厂推送 OTA 修改了内核配置，指纹不匹配将**自动跳过加载并安全回退到用户态实现**（如 `wireguard-go`），绝不强行 `insmod`。
3. **60 秒试跑熔断器（杜绝重启死循环）**
   - **加载前**：向持久目录写入 `trial.json`（记录模块名、版本、ABI 指纹、当前 `boot_id`、状态 `pending`）并 `sync` 落盘；
   - **加载**：执行纯内存 `insmod`；
   - **试跑观察期**：后台守护持续检查 60 秒（模块存在 + 控制面健康 + 无异常 dmesg Oops/BUG）；满 60 秒后将状态改写为 `confirmed`，才允许后续开机自动加载；
   - **熔断回退**：若 60 秒内发生 Kernel Panic 或看门狗硬重启，下次开机启动器检测到未确认的 `pending` 标记，**立即自动将该模块标为 `tripped`（永久禁用直至用户升级/手动重置）并在面板/时间线发出明确告警**。
4. **插件化隔离交付**
   - 仅以独立 `.rpkg` 实验扩展形式发布，不侵入 `zteplus` 主二进制；卸载插件或断电重启即可彻底清除，始终维持 `/Plugin ≥ 2.50 MiB` 余量。

---

## 6. 后续正式开工的最小闭环步骤

待社区缺陷收口、准备正式立项启动实验时，按以下 3 步顺序推进（每步均为最小可验证闭环）：

### Step 1：主力机巡天 BE5100（`SR7100`）单次只读探针（零写入）

在 BE5100 上执行只读查询，一次性补齐最后两块真机拼图：
1. 确认 `SR7100` 的 `/etc/autokernelconf` 与 `/kmodule/lib/modules/lan_test.ko` 是否与归档 `SR7110` 100% 一致；
2. 检查 `/proc/kallsyms` 中目标 `.ko` 所需 `__ksymtab_*` 导出符号是否齐全：

```sh
# 1. 核对内核版本、配置与 lan_test.ko 指纹
uname -a
sha256sum /etc/autokernelconf /kmodule/lib/modules/lan_test.ko 2>/dev/null || \
  md5sum /etc/autokernelconf /kmodule/lib/modules/lan_test.ko

# 2. 核对 WireGuard / sch_fq / ip_set / xt_TPROXY / tcp_bbr 关键导出符号
grep -E ' __ksymtab_(udp_sock_create|setup_udp_tunnel_sock|udp_tunnel_xmit_skb|udp_tunnel6_xmit_skb|dst_cache_init|dst_cache_get|rtnl_link_register|genl_register_family|kernel_neon_begin|register_qdisc|tcp_register_congestion_control|nfnetlink_subsys_register|xt_register_matches|xt_register_targets|nf_defrag_ipv4_enable|nf_defrag_ipv6_enable)$' /proc/kallsyms | sort
```

### Step 2：搭建离线交叉构建链 + `hello_zteplus.ko` 冒烟

- 基于 Linux `5.4.196` 源码树编写最小 ZTE ABI 头文件补丁与 `scripts/check_dwarf_abi.py` 门禁脚本；
- 产出第一个 `~2 KB` 的 `hello_zteplus.ko`（仅打印初始化/卸载日志），在 BE5100 验证 `insmod` / `dmesg` / `rmmod` 全链路零告警。

### Step 3：首个高价值主力 PoC — `wireguard.ko` + 60s 熔断器

- 编译家族 A `wireguard.ko` 并通过 DWARF 偏移断言；
- 配合 60 秒试跑熔断器在 BE5100 实机对比内核态 `wireguard.ko` 与现网 `wireguard-go` 的吞吐、CPU 与内存占用；
- 稳定后再扩展至 `zteplus-plugin-wireguard` 自动切换后端，以及家族 B/C/D 批量构建与 `ip_set.ko` 等后续模块。
