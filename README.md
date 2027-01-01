# 服务器安全加固

全新安装系统后首次运行一次：系统更新、防火墙、SSH 端口、SSH 密钥登录、Fail2ban、时间同步。

## 运行

以 root 登录服务器后执行：

```bash
wget -O deploy.sh https://raw.githubusercontent.com/Xrotor-dev/server-hardening/main/deploy.sh && bash deploy.sh
```

没有 wget 时：

```bash
curl -fsSL -o deploy.sh https://raw.githubusercontent.com/Xrotor-dev/server-hardening/main/deploy.sh && bash deploy.sh
```

- 系统：Debian 12 / 13，Ubuntu 22.04 / 24.04 / 26.04，AlmaLinux 9 / 10；其他系统不支持，直接退出
- 依次设置防火墙、SSH 端口、SSH 登录方式，直接回车使用默认值；确认摘要前不修改系统

## 内容

| 项目 | Debian / Ubuntu | AlmaLinux |
|------|------|------|
| 系统更新 | 更新全部软件包 | 更新全部软件包 |
| 防火墙 | UFW | firewalld |
| SSH 端口 | 修改后自动验证，失败自动还原 | 同左，并在 SELinux 中放行新端口 |
| SSH 密钥登录 | 验证可用后关闭密码登录 | 同左 |
| Fail2ban | 系统软件源 | EPEL |
| 时间同步 | 系统已有的服务，没有时安装 systemd-timesyncd | chrony |

- 防火墙：仅放行 SSH，可选放行 80、443；不启用时关闭系统自带的防火墙，并取消开机启动
- 修改 SSH 端口前，先在服务商云防火墙 / 安全组中放行新端口
- 系统更新只在当前大版本内进行，不更换软件源

## SSH 密钥登录

1. 写入公钥：服务器生成（提供下载命令），或粘贴本地 `.pub` 公钥
2. 在本地新窗口按提示测试登录
3. 系统日志确认登录成功后，关闭密码登录并复查

关闭密码登录前，放弃、出错或中断（Ctrl+C、断线）都会还原设置。服务器生成的私钥在完成后删除。root 密码仍可用于服务商控制台的 VNC 登录。

## Fail2ban

| 登录方式 | 规则（重复违规时封禁时长翻倍） |
|------|------|
| 允许密码登录 | 1 小时内失败 3 次，封禁 1 天，最长 4 周 |
| 仅密钥登录 | 10 分钟内失败 5 次，封禁 1 小时，最长 1 周 |

```bash
fail2ban-client status sshd             # 查看封禁
fail2ban-client set sshd unbanip <IP>   # 解除封禁
```

固定 IP 可在运行前写入 `deploy.sh` 开头的 `F2B_WHITELIST`。

## 无法登录时

通过服务商控制台的 VNC 登录后执行：

```bash
rm -f /etc/ssh/sshd_config.d/00-server-hardening-port.conf   # 恢复端口 22
rm -f /etc/ssh/sshd_config.d/00-server-hardening-auth.conf   # 恢复密码登录
reboot
```

重启后生效。Ubuntu 24.04 / 26.04 的 SSH 端口由 ssh.socket 监听，只执行 `systemctl restart ssh` 不会改变端口；部署结束时显示的恢复命令已按本机情况给出。

防火墙拦截时：Debian / Ubuntu 执行 `ufw disable`，AlmaLinux 执行 `systemctl stop firewalld`。

## 文件位置

| 用途 | 路径 |
|------|------|
| SSH 端口 / 登录方式 | `/etc/ssh/sshd_config.d/00-server-hardening-port.conf`、`00-server-hardening-auth.conf` |
| Fail2ban | `/etc/fail2ban/jail.d/99-server-hardening.local`、`/etc/fail2ban/fail2ban.d/99-server-hardening.local` |
| 运行日志 | `/var/log/server-hardening.log` |
