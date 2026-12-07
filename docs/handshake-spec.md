# MySQL caching_sha2_password 握手口径（服务端）

> 本文是客服工单（换库后老客户端全部登录失败）所依据的握手协议口径。
> 实现位于 `src/mysqlsha2/handshake.py`，链路阶段固定为
> **解析（parse）→ 挑战/摘要（scramble）→ 快路径（fast）→ 全量（full）→ 收尾（complete）**。

## 1. 服务端问候包（parse 阶段）

| 项 | 口径 |
| --- | --- |
| 协议版本 | 只接受 **10**，其余一律拒绝（不兼容 9 等旧协议号） |
| 版本串 `server_version` | 三段数字、可带后缀：`^\d+\.\d+\.\d+[-A-Za-z0-9.]*$`；整体长度 **≤ 32** |
| 连接号 `connection_id` | 整数，闭区间 **[1, 4294967295]**；布尔值不算整数 |
| 挑战串 `nonce` | `bytes`，**恰为 20 字节**，每字节为可打印字符（0x21–0x7E）；短于/长于 20 均拒绝 |
| 能力位 `flags` | 必须同时含 **协议 4.1（0x200）、安全连接（0x8000）、插件认证（0x80000）** 三位；多余位忽略、原样保留 |
| 插件名 `plugin` | 只认 `caching_sha2_password`（新式摘要，sha256）与 `mysql_native_password`（旧式摘要，sha1）两种 |

校验失败抛 `ValueError("invalid sha2 handshake")`；通过后产出 `stage="parse"`、`stages=["parse"]` 的解析状态。

## 2. 插件切换

- 只允许在客户端做出响应**之前**（parse 阶段）切换，**至多一次**。
- 目标插件必须是上述两种之一，且**不得与当前插件相同**。
- 重复切换、同插件切换、目标非法均拒绝。

## 3. 客户端响应推导（scramble 阶段）

### 3.1 空口令

- 响应固定为 **20 个零字节**（与插件无关），**不得据此放行**：快路径直接拒绝（`empty_password`），不进入后续认证、不产生缓存命中。

### 3.2 非空口令：摘要链（第三段必须拼入挑战串）

设口令字节为 `P`、挑战串为 `nonce`：

- 新式插件 `caching_sha2_password`（响应 32 字节）：
  ```
  first  = SHA256(P)
  second = SHA256(first)
  third  = SHA256(second + nonce)      # 第三段必须把挑战串拼进去
  resp   = XOR(first, third)           # 32 字节
  ```
- 旧式插件 `mysql_native_password`（响应 20 字节）：
  ```
  first  = SHA1(P)
  second = SHA1(first)
  third  = SHA1(nonce + second)        # 第三段必须把挑战串拼进去
  resp   = XOR(first, third)           # 20 字节
  ```

## 4. 快路径（fast 阶段）

只认缓存中的摘要条目，规则：

1. 空口令响应直接拒绝（见 3.1）。
2. 该用户**无缓存条目**：未命中，置 `pending / cache_miss`，转全量路径。
3. 有条目但**长度与响应不同**（或条目不是 bytes）：视同未命中，**把该条目逐出缓存**，置 `pending / cache_stale`，转全量。
4. 长度相同但**逐字节比对失败**：同样**逐出条目**，置 `pending / fast_mismatch`，转全量（快路径不得直接放行也不得直接终局拒绝）。
5. 长度相同且 `hmac.compare_digest` 逐字节相等：命中，`accepted / cache_hit`，走 fast 路径直接进入收尾。

## 5. 全量路径（full 阶段）

未命中一律进入全量路径。前置条件：**传输加密（tls=True）或有可用公钥（rsa_key 非空），两者皆无即拒绝**（`insecure_transport`）。

- **加密链路（tls=True）**：客户端上送明文口令 `plain`；服务端计算 `SHA256(plain)`，必须与账户保存值（`verifier`，64 位小写十六进制）**逐字节相同**，否则 `bad_password`；通过则 `accepted / tls_password`。
- **无加密链路（tls=False，rsa_key 可用）**：客户端用公钥包裹摘要，服务端解出的摘要同样必须与保存值**逐字节相同**（定长 32 字节 base64 包裹体），否则 `bad_password`；通过则 `accepted / rsa_password`。

## 6. 收尾（complete 阶段）与审计

- 仅 `accepted` 状态进入收尾：把本次响应以用户为键写入缓存（供下次快路径使用），阶段推进到 `complete`，`stages` 为全部五段。
- **只有收尾成功才产出审计记录**（含 user、plugin、path、tls、connection_id、response_len）。任一步失败：只保留到该步为止的阶段记录，`audit` 恒为空列表。

## 7. 通用性质

- 同一输入重复执行结果一致（确定性）。
- 除缓存字典（逐出/写入）外，**不得修改任何入参**。
- 任何阶段收到非预期状态的输入，原样返回该状态（幂等、不跳步）。
