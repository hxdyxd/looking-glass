# Looking Glass

一个独立的 Looking Glass，提供 ping、traceroute、mtr、nexttrace 和 BGP 查询，并带管理后台、QoS、访问日志和多节点配置。它不依赖其他管理系统。公开页面和后台支持中文和英语，语言跟随浏览器，也可以手动切换。

站点名称、ASN、节点地址、SSH 和 RouterOS 登录信息都放在配置文件里，不要写进代码。

## 运行

需要 Python 3。Linux 节点上需要 `ping`、`traceroute`，以及可选的 `mtr`、`nexttrace`。`nexttrace` 默认执行 `nexttrace -e -M` 并保留彩色输出，路径由 `nexttrace_bin` 指定。

```sh
cp config.example.json /etc/looking-glass/config.json
LG_CONFIG=/etc/looking-glass/config.json LG_DATA=/etc/looking-glass python3 lg.py
```

首次启动如果没有管理员口令哈希，会生成随机密码并写到数据目录的 `admin.pass`。后台地址是 `/admin/`。

## 配置

复制 `config.example.json` 后按实际环境修改：

- `nodes`：节点列表。后台以一行一个节点展示，点开后修改详细配置
- `nodes[].ssh_*`：Linux 主机的 SSH 地址、端口、账号，以及密码或密钥。主机留空表示 Looking Glass 本机
- `nodes[].ping` / `nodes[].traceroute`：`linux`、`ros` 或 `off`
- `nodes[].mtr` / `nodes[].nexttrace`：只在 Linux 主机上运行
- `nodes[].bgp`：开启后通过 RouterOS 查询 BGP
- `nodes[].ros_method`：`ssh` 或 `api`
- `nodes[].ros_host` / `ros_user` / `ros_password` / `ros_ssh_port` / `ros_api_port`：RouterOS 登录信息
- `qos.whitelist`：QoS 白名单，支持单个 IP 或 CIDR
- `qos.commands`：全局功能开关，和节点开关同时生效

真实地址和口令不要提交到公开仓库。`config.json`、`admin.pass` 和日志库已加入忽略列表。

## 部署

```sh
LG_HOST=192.0.2.10 ./deploy.sh
```

SSH 端口不是 22 时，同时设置 `LG_SSH_PORT`。`deploy.sh` 只更新程序和静态文件，不会覆盖设备上已有的 `/etc/looking-glass/config.json`。

## 许可证

本项目采用 MIT + NO CLAUDE License（MITNC-1.0），见 [LICENSE](LICENSE)。
