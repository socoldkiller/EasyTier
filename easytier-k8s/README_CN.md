# easytier-k8s — 极简 EasyTier Kubernetes Operator

[简体中文](./README_CN.md) | [English](./README.md)

[![EasyTier K8s Operator Docker](https://github.com/socoldkiller/EasyTier/actions/workflows/k8s-operator.yml/badge.svg)](https://github.com/socoldkiller/EasyTier/actions/workflows/k8s-operator.yml)

`easytier-k8s` 是一个面向 Kubernetes 的极简、可组合 EasyTier Operator。它只做 **L4 组网连接层**，不重复造轮子（L7 路由/TLS/鉴权交给 `ingress-nginx` / `traefik` / `cert-manager`，集群 DNS 交给 `CoreDNS`）。

## 核心能力（仅 1 个 CRD + 原生 `Service`）

1. **Service Ingress（Overlay → 集群）**：监听 `loadBalancerClass: easytier` 或注解 `easytier.io/expose: "true"` 的 `Service`，自动拉起无特权（默认 `--no-tun`）的代理 Pod，将集群服务暴露到 EasyTier 虚拟网，并将虚拟 IP/FQDN 回写到 `Service.status.loadBalancer.ingress`。
   - **L7 组合用法**：直接给集群里已有的 `ingress-nginx` 或 `traefik` 的 `LoadBalancer` Service 加上 `loadBalancerClass: easytier`（或 `easytier.io/expose: "true"`），即可通过 EasyTier 虚拟网访问所有 Ingress 路由。
2. **Service Egress（集群 → Overlay）**：给 `ExternalName` Service 加上 `easytier.io/peer-ip` 或 `easytier.io/peer-fqdn`，集群内 Pod 即可像访问普通 K8s Service 一样访问远端 EasyTier 节点（支持动态解析 `peer-fqdn`）。
3. **`Connector` CRD（子网路由 / 1:1 CIDR 映射 / Exit Node / Relay）**：声明式将集群 Pod/Service 网段广播到 EasyTier 网络，支持 EasyTier 原生的 `mappedRoutes` 1:1 CIDR 映射以解决多集群网段冲突。

## 单二进制架构

官方容器镜像（`ghcr.io/socoldkiller/easytier-k8s:latest`，原生支持 `linux/amd64` 与 `linux/arm64`）仅包含单个二进制 `easytier-operator` 以及排障用的 `easytier-cli`：

- **`easytier-operator run`**：运行 `Connector` 和 `Service` 两个控制器，支持两种控制面认证模式：
  - `static`（默认，去中心化）：读取 K8s Secret 中的 `network_name` + `network_secret` / `credential` 与对等节点地址。
  - `central-web`（中心化）：对接 `easytier-web` REST API，按工作负载自动签发临时作用域凭证并自动回收。
- **`easytier-operator proxy`**：单进程数据面（默认无 `NET_ADMIN` 特权、`--no-tun` 用户态模式），进程内直接内嵌 `easytier-core`（支持热更新端口转发与子网路由），并默认在 `127.0.0.1:15888` 暴露本地 RPC 端口供调试：
  ```bash
  kubectl -n easytier-system exec -it <proxy-pod> -- easytier-cli peer
  ```
- **`easytier-operator print-crds`**：输出 `Connector` CRD YAML 清单。

## 安装

### 方式 1：Helm 部署（去中心化 `static` 模式，推荐）

```bash
helm upgrade --install easytier-operator ./easytier-k8s/deploy/helm/easytier-operator \
  --namespace easytier-system --create-namespace \
  --set image.repository=ghcr.io/socoldkiller/easytier-k8s \
  --set image.tag=latest \
  --set auth.mode=static \
  --set auth.static.networkName=my-k8s-mesh \
  --set auth.static.networkSecret=my-super-secret \
  --set auth.static.peers="tcp://public.easytier.top:11010" \
  --set auth.static.virtualCidr="10.144.0.0/24"
```

### 方式 2：Helm 部署（`easytier-web` 中心化模式）

```bash
helm upgrade --install easytier-operator ./easytier-k8s/deploy/helm/easytier-operator \
  --namespace easytier-system --create-namespace \
  --set image.repository=ghcr.io/socoldkiller/easytier-k8s \
  --set image.tag=latest \
  --set auth.mode=central-web \
  --set auth.centralWeb.baseUrl=http://easytier-web.easytier-system.svc.cluster.local:11211 \
  --set auth.centralWeb.networkId=<network-uuid> \
  --set auth.centralWeb.username=<user> \
  --set auth.centralWeb.password=<pass>
```

## 使用示例

### 1. 配合 `ingress-nginx`（或 `traefik`）暴露整个集群的 L7 HTTP/HTTPS 服务

```yaml
apiVersion: v1
kind: Service
metadata:
  name: ingress-nginx-easytier
  namespace: ingress-nginx
  annotations:
    easytier.io/hostname: "k8s-ingress"
    # 可选：指定固定虚拟 IP
    # easytier.io/virtual-ip: "10.144.0.10"
spec:
  type: LoadBalancer
  loadBalancerClass: easytier
  selector:
    app.kubernetes.io/name: ingress-nginx
  ports:
    - name: http
      port: 80
      targetPort: 80
    - name: https
      port: 443
      targetPort: 443
```

或给任意已有 `ClusterIP` Service 加一行注解直接暴露：

```bash
kubectl annotate svc postgres easytier.io/expose="true" easytier.io/hostname="k8s-pg"
kubectl get svc postgres
```

### 2. 集群内 Pod 访问 EasyTier 远端节点（Egress）

```yaml
apiVersion: v1
kind: Service
metadata:
  name: office-nas
  namespace: default
  annotations:
    # 支持动态域名或固定虚拟 IP（二选一）
    easytier.io/peer-fqdn: "office-nas.et.net"
    # easytier.io/peer-ip: "10.144.0.20"
spec:
  type: ExternalName
  externalName: placeholder.invalid # Operator 会自动改写为内部代理 Service FQDN
  ports:
    - name: smb
      port: 445
      protocol: TCP
```

### 3. 子网路由与 1:1 CIDR 映射（`Connector`）

```yaml
apiVersion: easytier.io/v1alpha1
kind: Connector
metadata:
  name: cluster-router
spec:
  hostname: cluster-a-router
  replicas: 1
  subnetRouter:
    advertiseRoutes:
      - "10.42.0.0/16"
    mappedRoutes:
      - cidr: "10.43.0.0/16"
        mappedCidr: "10.243.0.0/16"
  exitNode: false
  relay:
    enabled: false
    foreignNetworkRelay: false
```

```bash
kubectl get cn -o wide
```

## 支持的 `Service` 注解一览

| 注解 | 说明 |
| --- | --- |
| `easytier.io/expose: "true"` | 将任意 `ClusterIP`/`NodePort` Service 暴露到 EasyTier 网络 |
| `easytier.io/hostname` | 指定代理节点在 EasyTier 中的 hostname |
| `easytier.io/virtual-ip` | 指定代理节点的静态虚拟 IPv4（如 `10.144.0.50`） |
| `easytier.io/peer-ip` | `ExternalName` Egress 目标 EasyTier 虚拟 IPv4 |
| `easytier.io/peer-fqdn` | `ExternalName` Egress 目标 EasyTier 节点名/FQDN（自动动态解析） |
| `easytier.io/acl-groups` | 逗号分隔的 ACL 分组（用于 `central-web` 凭证作用域） |
| `easytier.io/tun: "true"` | 按需启用内核 TUN 模式（默认 `false`，无特权 `--no-tun`） |
