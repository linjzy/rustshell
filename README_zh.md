# RustShell

[English](README.md)

跨平台无头（Headless）RustDesk 客户端：支持交互式远程终端、有界结构化命令执行、大文件断点续传、远程目录查询、原生 TCP 端口转发隧道，以及**单进程 Actor 化 MCP 服务端**。

支持 **Windows**、**macOS**、**Linux**，不依赖任何桌面 GUI 库。

## 快速开始

```bash
# 编译 Release 二进制
cargo build --release

# 直接连接远程设备（默认自动从本机 RustDesk2.toml 读取服务器与公钥）
./target/release/rustshell -i <设备ID> -w <设备密码>

# 显式指定中继服务器与公钥
./target/release/rustshell \
  --id <设备ID> \
  --server <ID服务器地址> \
  --key <公钥> \
  --password <设备密码>
```

## 命令与选项

```text
rustshell [OPTIONS] [COMMAND]

命令:
  exec <COMMAND>                                执行有超时边界的命令并输出 JSON（含真实退出码）
  push <LOCAL> <REMOTE>                         上传单个普通文件到远端完整路径
  pull <REMOTE> <LOCAL>                         从远端下载单个普通文件到本地完整路径
  ls [--hidden] [--json] <REMOTE>               通过文件通道查看远端目录、盘符（Windows 传 /）或单文件信息
  devices [--json] [--rustdesk-dir <DIR>]       原生读取本机已保存的 RustDesk 设备列表（不连远端）
  tunnel <LOCAL_PORT> <REMOTE_HOST> <REMOTE_PORT>  建立本地到远端目标的原生 TCP 端口转发隧道
  mcp [--wrapper <PATH>] [--rustdesk-dir <DIR>] 通过 stdio 启动单进程 RustDesk MCP 服务

选项:
  -i, --id <ID>              远程设备 ID
  -s, --server <SERVER>      ID 服务器地址 host[:port]（缺省回退本机 RustDesk2.toml）
  -p, --port <PORT>          ID 服务器端口 [默认: 21116]
  -k, --key <KEY>            服务器公钥（缺省回退本机 RustDesk2.toml 或内置公钥）
  -w, --password <PASSWORD>  设备固定密码（留空则交互式输入）
      --os-user <OS_USER>    Windows 系统登录用户名（用于锁屏/未登录桌面场景的终端提权）
      --os-pass <OS_PASS>    Windows 系统登录密码
  -q, --quit-key <CHAR>      退出交互式终端的 Ctrl+<字母> 快捷键 [默认: q]
  -d, --debug                启用调试日志
  -h, --help                 打印帮助
```

## 环境变量

CLI 参数优先级高于环境变量；服务器地址与公钥在未显式指定时会自动读取本机 `RustDesk2.toml`。

| 变量 | CLI 参数 | 说明 |
|---|---|---|
| `RUSTSHELL_ID` | `--id` | 远程设备 ID |
| `RUSTSHELL_SERVER` | `--server` | ID 服务器地址 |
| `RUSTSHELL_PORT` | `--port` | ID 服务器端口 |
| `RUSTSHELL_KEY` | `--key` | 服务器公钥 |
| `RUSTSHELL_PASSWORD` | `--password` | 设备密码 |
| `RUSTSHELL_PASSWORD_FILE` | `--password-file` | 保存设备密码的本机文件路径 |
| `RUSTSHELL_OS_USER` | `--os-user` | Windows 锁屏/未登录场景下的系统账号名 |
| `RUSTSHELL_OS_PASS` | `--os-pass` | Windows 系统账号密码 |
| `RUSTSHELL_QUIT_KEY` | `--quit-key` | 退出快捷键字母 (`a-z`) |
| `RUSTSHELL_DEBUG` | `--debug` | 设为 `1` 或 `true` 开启调试日志 |
| `RUSTDESK_CONFIG_DIR` | `--rustdesk-dir` | 覆盖本机 RustDesk 配置目录 |

## MCP 服务（`v0.6.0` 单进程架构）

`rustshell mcp` 在单进程内使用 Tokio Actor 管理所有设备的终端、文件与端口转发会话，运行期零外部会话子进程：

```bash
# 方式一：兼容既有控制脚本 wrapper（自动通过 mcp-config 握手获取配置，多端免改启动参数）
rustshell mcp --wrapper /absolute/path/to/rustshell.sh

# 方式二：无脚本原生模式（直接读取 RustDesk2.toml + 密码文件或环境变量）
rustshell mcp --password-file ~/.config/rustshell/password
```

核心架构特性：
- **零凭据暴露 & 已保存设备白名单**：工具参数与输出绝不包含密码或公钥，仅允许访问当前本机 `peers/*.toml` 中已保存的设备。
- **常驻无回显终端 Worker 与多 `terminal_id` 隔离**：命令通过 `<=512` 字节 Base64 行流式喂入常驻 Worker（最大支持 64 KiB 脚本），消除 Windows 双层 `-EncodedCommand` 长度限制与二次冷启动开销；增量帧解析器全局剥离 ConPTY 光标控制符与自动折行；单次超时或客户端取消仅关闭当前 `terminal_id`，无需断开加密连接重连，且绝不自动重放命令。
- **完整直连降级中继链路**：直连探测失败后自动向 `hbbs` 申请 `RequestRelay` 分配配对 `uuid` 再接入 `hbbr`，解决同出口公网 IP 下局域网隔离无法降级中继的问题。
- **流式校验、实时进度与 `>4 GiB` 自动分块收尾**：文件传输支持 `notifications/progress` 实时进度通知、`overwrite: false` 防误覆盖、最多 32 次有进度断线自动续传；当 `>4 GiB` 文件因 RustDesk 32 位偏移限制在尾部发生重传停滞时，服务端自动协调双通道完成 SHA-256 校验分块收尾与原子替换。

### MCP 工具列表

| 工具名 | 通道 | 只读注解 | 说明 |
|---|---|---|---|
| `rustdesk_list_devices` | 本机 TOML | 是 | 实时读取 `peers/*.toml` 返回 `id`、`hostname`、`alias`、`platform`、`username`，不连接远端 |
| `rustdesk_list_path` | `file` | 是 | 免开终端查询远端目录内容、Windows 盘符（传 `/`）或单文件大小/修改时间 |
| `rustdesk_run_command` | `terminal` | 否 | 在可复用常驻终端 Worker 中执行命令并返回真实退出码、`stdout`、`stderr` 与耗时 |
| `rustdesk_upload_file` | `file`（含自动分块兜底） | 否 | 上传单个文件并返回字节数与本地 SHA-256，支持 `overwrite` 控制与自动续传 |
| `rustdesk_download_file` | `file`（含自动分块兜底） | 否 | 下载单个文件并返回已校验本地 SHA-256，支持 `overwrite` 控制与自动续传 |
| `rustdesk_open_tunnel` | `port_forward` | 否 | 建立本地 TCP 监听（传 `0` 自动分配空闲端口）转发至远端 `remote_host:remote_port`，含预检认证 |
| `rustdesk_list_tunnels` | 内存注册表 | 是 | 查询当前活动端口转发隧道、活跃连接数与收发字节计数 |
| `rustdesk_close_tunnel` | 内存注册表 | 否 | 按 `tunnel_id` 或 `all: true` 关闭端口转发隧道并立即释放本地端口 |

## 容器镜像

仓库通过原生 amd64 / arm64 构建器向 `ghcr.io/linjzy/rustshell` 发布多架构镜像：

```bash
docker run --rm -it \
  -v "$PWD:/data" -w /data \
  -e RUSTSHELL_ID -e RUSTSHELL_SERVER -e RUSTSHELL_KEY -e RUSTSHELL_PASSWORD \
  ghcr.io/linjzy/rustshell:latest \
  push /data/report.txt /Users/name/Desktop/report.txt
```

## 许可证

AGPL-3.0
