# 节点部署形态与数据根映射

节点（Tenon-Node）支持两种部署形态，二者在**挂载路径语义**上不同。
配错时训练容器起不来，报错是 `mounts denied: The path ... is not shared from the host`。

## 裸机节点

直接运行在主机上，`docker` 命令由本机 daemon 执行。

- 节点数据根就是主机上的真实路径（默认 `<node 安装目录>/data`）。
- `host_data_root` **留空**。
- 挂载源路径与容器内路径一致，无需额外配置。

## 容器化节点

节点自身运行在容器里，通过挂载 `docker.sock` 创建**兄弟容器**。

- 兄弟容器的挂载由**宿主机 daemon** 执行，它看不到节点容器内的 `/app/data`。
- 必须配置 `host_data_root`，指向「节点容器内数据根」在**宿主机上的对应目录**。

### 配置示例

节点容器启动时把宿主机目录挂到 `/app/data`：

```yaml
services:
  node_agent:
    pid: host # 开启按进程 GPU 归因（NVML PID 映射到容器内进程）
    volumes:
      - /var/lib/tenon/node-data:/app/data
      - /var/run/docker.sock:/var/run/docker.sock
```

> **按进程 GPU 采样说明**：当容器化节点需要采集训练任务的按进程显存/算力遥测时，须为节点容器配置 `pid: host`（或 `docker run --pid=host`），否则节点进程无法在独立 PID 命名空间内关联兄弟容器进程，会在节点日志中触发 `--pid=host` 告警并丢弃无法识别的 PID 采样。

节点的 `config.toml` 里声明反向映射：

```toml
# 节点容器内数据根 → 宿主机路径
host_data_root = "/var/lib/tenon/node-data"
```

训练任务的工作区在节点内是 `/app/data/workspaces/<id>`，节点创建兄弟容器时会把
挂载源改写成 `/var/lib/tenon/node-data/workspaces/<id>`，宿主机 daemon
才能找到它。

## 排查清单

出现 `mounts denied` 时依次确认：

1. 节点是否运行在容器内（`/.dockerenv` 存在，或节点进程的 `docker` 指向
   `docker.sock`）；是则必须配置 `host_data_root`。
2. `host_data_root` 是否等于节点容器启动时挂在数据根上的**宿主机**路径。
3. 该宿主机路径是否位于 Docker Desktop 允许共享的目录内（macOS/Windows 的
   File Sharing 设置），Linux 上则确认 SELinux/AppArmor 未拦截。
4. 配置修改后需重启节点进程：`host_data_root` 在启动时读取。

## 相关配置项

| 配置键 | 形态 | 说明 |
|---|---|---|
| `host_data_root` | 容器化节点必填 | 节点容器数据根在宿主机上的路径 |
| `trusted_download_hosts` | 两种形态都可能需要 | 节点下载制品/模型时允许的主机白名单（含端口） |
| `server_host` / `server_port` | 两种形态 | Panel 地址；容器化节点填**节点容器可达**的地址，不是 `localhost` |
