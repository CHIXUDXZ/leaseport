# LeasePort

管本机开发进程和端口的小工具。Windows 优先，纯 Python 标准库，没有第三方依赖。

## 为什么写这个

用 AI 写代码之后，本机后台进程越来越多。会话关了，服务还开着；端口被占了，不知道是谁占的；两个 Agent 同时干活，还可能互相把对方的服务杀掉。macOS 上已经有几个类似工具，Windows 上基本没有，所以写了这个。

## 用法

需要 Python 3.9 以上。

```bat
python leaseport_core.py list
```

```
端口     PID     进程                归属              状态
3000    8124    node.exe            Claude Code       运行中
5432    6102    postgres.exe        未知/手动          运行中
5173    9901    node.exe            未知/手动          孤儿
```

常用命令：

```bat
python leaseport_core.py whois 3000          :: 这个端口是谁占的
python leaseport_core.py agents              :: 按 Agent 会话分组看
python leaseport_core.py kill --orphaned     :: 清理孤儿进程
python leaseport_core.py kill 3000           :: 停掉 3000 端口的服务
python leaseport_core.py free-port           :: 找一个空闲端口
python leaseport_core.py dashboard           :: 打开本地仪表盘
```

带租约启动服务，到期自动回收，不用惦记着关：

```bat
python leaseport_core.py exec --free-port --ttl 120m -- npm run dev
```

## 它怎么判断归属

两个信号：一是进程树，往上追父进程链，看是不是某个 Agent 拉起来的；二是租约记录，通过 `exec` 或 `reserve` 登记的端口直接认领。判断不了的标"未知/手动"，不会瞎猜。

停进程时有几条保护：系统进程不碰；别的 Agent 的服务拒绝误杀（除非 `--force`）；pm2、nodemon 这类守护进程会先警告，因为直接杀会被拉起来。

## MCP

`python leaseport_core.py mcp` 可以作为 MCP 服务器接进 Claude Code、Cursor 等工具，让 Agent 通过工具查端口、领租约，而不是自己乱杀进程。

## 数据

租约和历史记录存在 `~/.leaseport/`，纯本地，不联网，不收集任何东西。命令行里出现的 token、password 会在显示时打码。

其他命令：`drift` 查端口漂移、`gpu` 查显存归属、`setup-hooks` 给 Claude Code 装会话结束自动回收钩子、`tray` 托盘模式（需 `pip install pystray Pillow`）、`watch` 持续监控、`history` 查操作记录。

## 打包 exe

```bat
pip install pyinstaller
pyinstaller --onefile --name LeasePort 启动程序.pyw
```

生成的 `dist\LeasePort.exe` 是单文件，不需要装 Python。仓库里也配了 GitHub Actions（`.github/workflows/build.yml`），推 tag 后自动在 Windows 上构建并跑冒烟测试。

## 还没做的

- Windows 原生界面（目前是命令行 + Web 仪表盘）
- 代码签名（未签名的 exe 首次运行会被 SmartScreen 拦一下）

## 许可

MIT
