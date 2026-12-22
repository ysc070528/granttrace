# 安全的远程 OpenAPI `$ref` 解析

[English](remote-references.md) · [返回项目首页](../README.zh-CN.md)

GrantTrace 支持通过 HTTPS 解析远程 OpenAPI Schema 引用（`$ref`），并内置严格的纵深防御控制，防范服务端请求伪造（SSRF）、DNS 重绑定（DNS Rebinding）、凭据泄露、资源耗尽及本地文件读取。

---

## 1. 默认关闭的安全基线

默认情况下，**远程 `$ref` 解析完全关闭**。

- 任何包含远程 `$ref`（例如 `https://schemas.example.com/user.yaml#/User`）的 OpenAPI 规范都会在初始化或 Schema 解析阶段被直接拒绝。
- 未启用远程解析时，**零网络请求、零 DNS 查询、零 Socket 连接**。
- GrantTrace 严格按 fail-closed 退出，确保不可信的规范契约无法触发外联请求或探测内网拓扑。

---

## 2. 显式启用远程引用

拉取远程 Schema 必须**同时满足两项显式条件**：

1. 命令行传入 `--allow-remote-refs`。
2. 至少通过 `--remote-ref-host <HOST>` 明确授权一个远程主机名。

```bash
# 授权单个外部 Schema 仓库主机
granttrace scan --spec openapi.yaml --config config.json \
  --target https://authorized-test.example \
  --allow-remote-refs \
  --remote-ref-host schemas.example.com

# 授权多个外部主机
granttrace scan --spec openapi.yaml --config config.json \
  --target https://authorized-test.example \
  --allow-remote-refs \
  --remote-ref-host schemas.example.com \
  --remote-ref-host cdn.models.example.org
```

> **校验规则：**
> - 只传 `--allow-remote-refs` 但未提供 `--remote-ref-host` 会报错退出（退出码 `2`）。
> - 只传 `--remote-ref-host` 但未传 `--allow-remote-refs` 同样报错退出（退出码 `2`）。
> - 主机名按大小写不敏感的 ASCII 精确匹配，**禁止**通配符域名或子域通配（如 `*.example.com`）。
> - 只能传入纯主机名（如 `schemas.example.com`）；若带有协议、端口、路径、凭据或空值（如 `https://schemas.example.com`、`schemas.example.com:443`），一律报错退出（退出码 `2`）。
> - 国际化域名必须写成 IDNA Punycode 形式（如 `xn--bcher-kva.example`，而非 `bücher.example`）；IP 字面量按规范化形式比对，IPv6 可带或不带方括号。
> - `--allow-http` 与 `--insecure` **仅作用于被测目标 API**，绝不会降低远程 Schema 拉取的 TLS 要求。

---

## 3. 纵深安全控制

### A. 强制 HTTPS 与标准 443 端口
- 仅接受 `https://` URL；`http://`、`file://`、`ftp://`、`data://` 及其他协议一律拒绝。
- 仅允许标准端口 `443`；显式指定非标端口（如 `:8443`、`:8080`）一律拒绝。
- 包含 userinfo 凭据的 URL（如 `https://user:pass@host/`）立即拒绝。
- 强制开启严格 TLS 证书链校验与主机名（SNI）核验，不可关闭。

### B. 严格的 SSRF 地址过滤
建立连接前，解析出的全部 IPv4（A）与 IPv6（AAAA）地址都会逐一校验，禁止访问以下地址段：
- 回环地址（`127.0.0.0/8`、`::1`）
- 私有网络（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`fc00::/7`）
- 链路本地与组播地址（`169.254.0.0/16`、`fe80::/10`、`224.0.0.0/4`、`ff00::/8`）
- 运营商级 NAT（`100.64.0.0/10`）
- 云厂商元数据地址（`169.254.169.254`、`169.254.170.2`、`100.100.100.200`）
- IPv4 映射的 IPv6 地址（如 `::ffff:127.0.0.1`、`::ffff:169.254.169.254`）
- 内嵌受阻断 IPv4 目标的 IPv6 过渡地址：6to4（`2002::/16`，如 `2002:a9fe:a9fe::1`）、Teredo（`2001::/32`）与 NAT64（`64:ff9b::/96`）
- IPv4 兼容地址（`::/96`）、本地用途 NAT64（`64:ff9b:1::/48`）与已弃用站点本地地址（`fec0::/10`）
- 上述规则由 GrantTrace 直接判定，不单纯依赖不同 Python 小版本间存在差异的 `ipaddress` 默认分类。
- **多 IP 全有或全无（Fail-Closed）**：若同一域名解析出多个 IP，只要其中**任意一个** IP 不可路由或命中禁区，整次连接立即拒绝。

### C. 防 DNS 重绑定（IP 绑定直连）
为消除检查时与使用时（TOCTOU）之间的 DNS 重绑定窗口：
- Socket 通过 `PinnedIPHTTPSConnection` 直接连接已通过安全校验的 IP 地址，连接阶段不再发起第二次 DNS 解析。
- TLS 握手仍按原始目标主机名发送 SNI 并校验证书主体。

### D. 禁止一切 HTTP 重定向
- 严格禁止 `301`、`302`、`303`、`307`、`308` 等一切 HTTP 3xx 重定向。
- 远程 Schema 服务器若尝试重定向（例如跳往内网地址或未授权主机），会立即触发安全错误并按 fail-closed 终止。

### E. 严格的资源与超时上限
防范压缩炸弹、慢速连接（Slowloris）及循环引用耗尽内存：
- **单文档最大体积**：`512 KiB`（`524,288` 字节），流式分块实时计数。
- **累计下载总上限**：跨全部远程文档最多 `2 MiB`（`2,097,152` 字节）。
- **最多远程文档数**：最多 `4` 份不同远程文档。
- **最大 `$ref` 嵌套深度**：`10` 层。
- **单文档绝对截止时间**：`3.0` 秒（覆盖 DNS、建连、TLS、响应头与完整响应体）。这是绝对挂钟上限而非单次 `recv` 超时：慢速滴灌的响应会在截止时间到达时被切断，截断内容绝不会被当作完整文档。
- **完整性校验**：实际字节数短于声明的 `Content-Length` 时直接拒绝。
- **YAML 别名展开上限**：锚点与别名最多只能额外展开 `max(250,000, 10 × 文档自身节点数)` 个节点，递归别名直接拒绝（本地 YAML 规范同样适用）。
- 不解码未请求的自动压缩流。

### F. 与本地文件系统彻底隔离
- 远程文档在任何情况下都**不能**引用本地文件；远程 Schema 内出现 `file://` 或本地路径会立即抛出 `RemoteRefSecurityError`。
- 远程文档内的相对引用（如 `../models/item.yaml`）严格相对于该远程 URL 解析，且目标主机仍须在已授权的 HTTPS 白名单内。

### G. 凭据彻底隔离
- 拉取远程 Schema 始终是无认证的只读请求。
- `identities` 中为被测 API 配置的认证头（`Authorization`、`Cookie`、`X-API-Key`、Bearer Token 等）**绝不会**随远程 Schema 请求发出。
- 发往远程 Schema 主机的请求头严格限制为 `Host`、`User-Agent`、`Accept` 与 `Connection`。

---

## 4. Fail-Closed 错误处理

一旦远程 `$ref` 因任何原因失败（超时、TLS 校验失败、命中 SSRF 规则、HTTP 4xx/5xx、响应截断、尝试重定向、超出体积上限或 JSON/YAML 语法错误）：
- 违反安全策略（未开启远程引用、主机未进白名单、命中 SSRF 或传输安全违规）会在规范加载阶段直接终止扫描。
- 抓取或解析失败会将受影响的操作/检查标记为 `INCONCLUSIVE`（`reason_category: unresolved_reference`，包含整条路径项 `$ref` 失败的情况），配合 `--fail-on-error` 可在流水线中显式拦截。
- 受影响的检查对目标 API 发送 **0 个探测请求**，绝不会因远程引用失败产生误报的 `CONFIRMED` 或虚假的 `SECURE`。

---

## 5. 离线模式的零网络保证

即使命令行传入了 `--allow-remote-refs`，离线模式也**绝不发起任何远程下载或 DNS 解析**：
- `granttrace plan`（`--dry-run`）：依赖远程 `$ref` 的操作在计划中记为 `INCONCLUSIVE`（`unresolved_reference`）并给出警告，计划本身正常生成。
- `granttrace validate`（`--validate-config`）：未解析的远程 `$ref` 会报告离线校验错误（`"cannot be fetched in offline validation mode"`）并以退出码 `2` 结束。
- `granttrace init`（`--init-config`）：不允许与 `--allow-remote-refs` 或 `--remote-ref-host` 同时传入。

只有真实扫描才会在上述配额与安全边界内按需解析远程引用，不存在任何预探测请求。
