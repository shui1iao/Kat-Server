# Kat-Server v0.9.0

Go 原生一体化安装管理与同协议多入站版本。管理入口为 `kat manage`，不再依赖 python3；代理协议和转发热路径保持不变。

## 本版更新
- **内置完整管理入口**（`internal/katmgr`）：
  - 中文交互首页与协议/入站选择菜单，提示和秘密输入从 `/dev/tty` 读取；无 tty 或 `--yes` 不等待输入；
  - 支持 install、modify、uninstall、view/config、status、logs、start/stop/restart、update、migrate 及 GUKO `capabilities` 单行 JSON 接口；
  - 使用当前 kat 校验后原子自安装；包装脚本可通过 `KAT_MANAGE_SOURCE_SHA256` 传递来源摘要，kat 独立重算核对。换内核必须 update，下载/本地候选均校验，失败自动恢复旧二进制和运行状态。
- **同协议多个命名入站**：
  - 默认依次为 kind、kind-2、kind-3……，支持 `--name` 指定；同协议多候选时必须明确选择，交互菜单逐个列出；
  - 迁移来的附加命名入站，只要形状与 TLS 标记完整也可修改/卸载；其它形状只读保全；
  - 新建名字采用内核与 GUKO 可表达范围的交集 `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`。既有不符合者标明「名称不受管理支持，只读」，内核名称校验不改。附加 TLS 节点在原协议证书目录下使用独立摘要子目录。
- **兼容 Python Manager v0.2.0 磁盘契约**：
  - 直接接管原 `kat.service`、`/etc/kat/config.json`、按入站命名的注释标记和内核记录，无需再迁移；
  - 保留属主/权限、可信父目录、符号链接/TOCTOU、锁、systemd 单元来源/drop-in、端口冲突及凭据隐藏检查；Go 原生证书生成/配对/SNI 校验，无需 openssl；
  - 修改通过完整内核 check、原子写入和同步 reload，失败恢复配置/标记/证书并再次 reload，不用重启兜底；旧布局迁移保留打码预览、严格合并、私有备份、全部监听核验和完整回滚；
  - 更新启动检查额外确认稳定 active 与同一非零 MainPID，避免把 systemd 失败重启间的瞬态 active 当作成功；回滚检查每步 systemctl 结果并回读 enabled/active，不完整时如实报告期望与实际状态；
  - 清理/覆盖证书按规范路径、解析目标和 dev/inode 核对所有 TLS 引用，包括只读证书列表；任何引用无法确认就保留材料。来源摘要只认证执行件，update/显式 binary 的候选摘要独立校验。
- **旧布局升级顺序**：已装内核 ≥0.8.4 时先用临时 0.9.0 migrate，再 update；更旧的受支持旧布局须临时用 Python Manager v0.1.4 更新至 0.8.4 后再走上述流程，不能在旧布局下直接执行新的 manage update。README 列明依据与限制。

## 验证与边界
- 移植 Python 的 40 项回归场景（Python 语法/helper pin 检查改为原生无 Python/openssl 执行依赖检查），补充多入站、名字只读规则、机器接口、自安装、更新/证书事务及失败回滚测试；全仓 `go test ./...` 和 `go vet ./...` 通过。
- Hytron 一次性 systemd 容器验证：Python v0.2.0 布局接管与附加入站 PID 不变热改、无 Python 首次自安装与多 AnyTLS 增改删、Python v0.1.4 旧布局迁移与人为启动失败回滚、两份构建更新与坏候选自动退回；Go 操作前已移除 python3。另验证下载包装入口的 HTTP Release/同源摘要、来源环境变量及 stdin 为 `/dev/null` 的 tty 菜单首次 SS 安装。
- 发布前审查修复补充了别名共享证书清理/覆盖、回滚命令失败与最终状态、来源/候选摘要独立、发布标题一致性及旧布局顺序回归；隔离容器实测 update 成功/失败、卸载共享材料保留、回滚不完整如实报告，并用真实 v0.8.3 完成旧 Python → 0.8.4 → 迁移 → 0.9.0 的桥接。
- 不新增依赖，不改 `internal/ss`、`internal/anytls`、`internal/udpmmsg`；不代表客户端全矩阵、长期运行或 ACME 实际签发测试。SOCKS5 仍是明文；AnyTLS 随机/legacy-insecure 和 Trojan 自签模式仍要求客户端跳过证书校验，请理解身份验证边界。

# Kat-Server v0.8.4

Linux 服务端稳定性加固、跨端模块字节级同源统一与边界防御正式发布版（配套 Kat-Client v0.2.38 / Windows Core v0.8.23 与 Kat-Manager v0.1.4）。

## 本版更新
- **TCP 半关闭与 `TCP_INFO` 出站真实载荷看门狗加固**（`internal/kernel/relay.go`、`tcp_progress_linux.go`、`stats/stats.go`）：
  - 修复双向转发在半关闭一侧收到 EOF 后提前中断反向未读完响应流的边界缺陷，并升级统计滑动窗口为无锁环形原子槽位；
  - Linux `TCP_INFO` 空闲看门狗支持内核发送缓冲区排队持续冲刷判定（仅计入真实出站字节 `Bytes_acked + NotSent + Unacked` 增长，剔除零载荷 RTO 重传伪进展），既避免跨洋高延迟大块传输误断活跃长连接，又确保对端黑洞死连接按 `tcp_idle` 准时回收。
- **双端协议与批处理共享包 100% 字节级同源收敛**（`internal/{ss,anytls,udpmmsg}`）：
  - 将 `udpmmsg` 抽离为双端共享包并补齐 `ReadBatch` 空批防御与非 Linux 回退路径单元测试，服务端与客户端 `ss` / `anytls` / `udpmmsg` 生产实现 100% 字节一致。
- **AnyTLS 配置与并发热重载防御加固**（`internal/anytls/config.go`、`internal/kernel/trojan_fallback.go`）：
  - `ValidatePaddingScheme` 拦截负包序号、负数或 `>65535` 长度范围、超界 `stop`、重复整数包序号（如 `"0"` 与 `"00"`/`"+0"`）及科学计数法 `c`；
  - 补齐 API 并发热重载、Unix Socket 权限边界及 Trojan 回落超时/防环路回归测试套件。
