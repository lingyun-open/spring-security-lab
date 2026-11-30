# Spring Security Lab

一个用来练手的安全实验场：Spring Boot 3.3 + Spring Security 6 + jjwt + Spring Authorization Server。
把「登录 → 签发 JWT → 校验 → 角色/权限 → 401/403/429 → 审计」整条链路完整跑通，并且每个功能都有可点的验证入口。

> 仓库：<https://github.com/lingyun-open/spring-security-lab>

## 功能一览

| 功能 | 实现要点 | 代码位置 |
| --- | --- | --- |
| JWT 登录 | HS256 签发 + 验签，stateless，401/403 统一 JSON | `jwt/JwtTokenProvider`、`jwt/JwtAuthenticationFilter` |
| 图形验证码 | Java2D 生成，答案只存服务端，一次性消费，带 TTL | `captcha/CaptchaService` |
| 限流 | 单 IP 滑动窗口，登录/验证码分别限额，429 + Retry-After | `ratelimit/RateLimitFilter` |
| 账号锁定 | 同一账号连续失败 N 次锁 M 分钟（防撞库） | `auth/LoginAttemptService` |
| RBAC | token 只带角色，权限点服务端实时换算，`hasAuthority` 控制 | `rbac/RbacService`、`RbacDemoController` |
| 审计日志 | 注解切面 + 401/403/429 钩子，内存环形缓冲 + AUDIT logger | `audit/AuditService`、`AuditAspect` |
| OAuth2 授权服务器 | client_credentials 签发 JWT，token / introspect 端点 | `config/OAuth2AuthorizationServerConfig` |
| 测试入口 | 内置控制台、Swagger UI、requests.http | `static/index.html`、`OpenApiConfig` |

## 1. 环境

| 项 | 版本 |
| --- | --- |
| JDK | 21（Temurin） |
| Maven | 3.9.16 |
| Spring Boot | 3.3.5 |
| Spring Security | 6.3.x |
| Spring Authorization Server | 1.3.x（Boot 托管） |
| jjwt | 0.12.6 |
| springdoc-openapi | 2.6.0 |

## 2. 启动与测试入口

```bash
git clone https://github.com/lingyun-open/spring-security-lab.git
cd spring-security-lab
mvn clean package                 # 30 个测试
java -jar target/spring-security-lab-1.0.0.jar
```

演示账号（内存用户，BCrypt 存储）：

| 用户名 | 密码 | 角色 | 能做什么 |
| --- | --- | --- | --- |
| alice | alice123 | ROLE_USER | 看自己的资料、看订单 |
| bob | admin123 | ROLE_ADMIN, ROLE_USER | 全部权限：下单、用户管理、审计 |
| auditor | audit123 | ROLE_AUDITOR | 只能看审计日志，不能碰订单/用户 |

**① 内置控制台（推荐）**：<http://localhost:8080/>
输验证码登录后，左侧按钮把正常链路、RBAC、异常与防护、OAuth2 全部点一遍；右侧实时显示状态码 / 期望值 ✓✗ / 耗时 / 响应体，下方是审计表和执行记录。

**② Swagger UI**：<http://localhost:8080/swagger-ui.html>
先调 `GET /api/auth/captcha`，再登录拿 token，点右上角 Authorize 粘贴 token 原文（不要加 `Bearer `）。

**③ requests.http**：IDEA 点 ▶ / VS Code REST Client。先发「取验证码」，把 `captchaId` 和图片里的 4 位填进变量再登录。

## 3. 核心设计

### 3.1 JWT 认证链

```
请求 → RateLimitFilter（仅 login / captcha） → JwtAuthenticationFilter → 授权规则 → Controller
```

- `SessionCreationPolicy.STATELESS`，关 csrf / formLogin / httpBasic；token 放 header，不碰 Cookie。
- 过滤器解析失败**不抛异常**，把原因写进 request attribute，交给 `RestAuthenticationEntryPoint` 输出统一 401 JSON。
- 401 = 不知道你是谁（没 token / 无效 / 过期）；403 = 知道你是谁但没权限。

### 3.2 图形验证码

- `GET /api/auth/captcha` 返回 `{captchaId, imageBase64, expireSeconds}`，**答案不返回**。
- 答案存服务端 Map，TTL 120 秒；校验时先 `remove()` 再比对，保证**一次性**——输错也作废，防止一张图反复撞。
- 字符集去掉 `0O1I`，加干扰线 / 噪点 / 旋转，Java2D 直出 PNG，不引第三方库。

### 3.3 限流与账号锁定（两道不同的防线）

| | 限流 | 锁定 |
| --- | --- | --- |
| 维度 | 单 IP + 单接口，每分钟次数 | 单账号连续失败次数 |
| 目的 | 挡高频洪水 | 挡慢速撞库 |
| 阈值 | 登录 10 次/分钟、验证码 30 次/分钟 | 连续 5 次失败锁 5 分钟 |
| 响应 | 429 + `Retry-After` | 429 + 剩余秒数 |

限流是滑动窗口（`ConcurrentHashMap` + 时间戳队列），**单机内存**；多实例必须换 Redis（`INCR + EXPIRE` 或 ZSET），否则每个实例各算各的。

限流过滤器注册成 Servlet 过滤器（`Ordered.HIGHEST_PRECEDENCE`，只匹配 `/api/auth/login`、`/api/auth/captcha`），跑在整条 Security 链之前——洪水请求连 token 都不用解析。

### 3.4 RBAC：角色 → 权限点 → 接口

- token 里**只放角色**（`ROLE_USER` / `ROLE_ADMIN` / `ROLE_AUDITOR`），不放权限。
- 每次请求由 `RbacService` 现算权限点，追加到 `Authentication` 的 authorities。
- 接口只认权限点：`@PreAuthorize("hasAuthority('order:write')")`。

这样调整「角色有哪些权限」立刻生效，不用等 token 过期；新增角色也不用改任何 Controller。

| 角色 | 权限点 |
| --- | --- |
| ROLE_USER | user:read, order:read |
| ROLE_ADMIN | user:read, order:read, order:write, admin:manage, audit:read |
| ROLE_AUDITOR | user:read, audit:read |

### 3.5 审计日志

三个来源：

1. `@Audited("ORDER_CREATE")` + `AuditAspect` 环绕通知，自动记成功/失败和方法名；
2. 认证相关：`LOGIN_SUCCESS` / `LOGIN_FAILURE` / `CAPTCHA_FAILURE` / `ACCOUNT_LOCKED`；
3. 防护相关：`AUTH_REQUIRED` / `TOKEN_INVALID`（401）、`ACCESS_DENIED`（403）、`RATE_LIMITED`（429）。

落点是「内存环形缓冲 500 条 + 独立 `AUDIT` logger」，用 `GET /api/audit/logs?limit=20` 查看（需要 `audit:read`）。生产应改成只追加的库表或消息队列。

### 3.6 OAuth2 授权服务器

`/oauth2/token` 走 `client_credentials`，客户端 `demo-client / demo-secret`（密钥 BCrypt 存储）：

```bash
curl -u demo-client:demo-secret -d "grant_type=client_credentials&scope=read" \
  http://localhost:8080/oauth2/token
```

签发 RS256 JWT，`/oauth2/introspect` 可校验。这条链 `@Order(1)` 只接管 `/oauth2/**` 与 `/.well-known/**`，业务接口仍走自建 JWT，两套体系互不影响。

> 想演示「用户授权」的 `authorization_code`：给 `RegisteredClient` 加 `AUTHORIZATION_CODE` + PKCE 和真实 `redirect_uri`，并在 AS 链上开启 `formLogin`。默认没开，避免和自建登录页混淆。

## 4. 目录结构

```
src/main/java/com/example/securitylab/
├── SecurityLabApplication.java
├── config/
│   ├── SecurityConfig.java                  过滤链(Order 2)、用户、过滤器注册
│   ├── OAuth2AuthorizationServerConfig.java OAuth2 授权服务器链(Order 1)
│   ├── OpenApiConfig.java                   Swagger bearerAuth
│   ├── RestAuthenticationEntryPoint.java    401 JSON + 审计
│   ├── RestAccessDeniedHandler.java         403 JSON + 审计
│   └── GlobalExceptionHandler.java          400/401/429 统一响应
├── jwt/         JwtProperties / JwtTokenProvider / JwtAuthenticationFilter
├── captcha/     CaptchaProperties / Captcha / CaptchaService
├── ratelimit/   RateLimitProperties / SlidingWindowRateLimiter / RateLimitFilter
├── auth/        LoginLockProperties / LoginAttemptService / AccountLockedException
├── rbac/        RbacService
├── audit/       AuditEvent / AuditActions / AuditService / Audited / AuditAspect
├── controller/  AuthController / DemoController / RbacDemoController / AuditController
└── dto/         LoginRequest / LoginResponse / MeResponse / ErrorResponse

src/main/resources/static/index.html          测试控制台
requests.http                                 23 个可直接运行的请求
```

## 5. 接口清单

| 方法 | 路径 | 权限 | 说明 |
| --- | --- | --- | --- |
| GET | /api/auth/captcha | 公开 | 取图形验证码 |
| POST | /api/auth/login | 公开 | 验证码 + 密码 → token |
| POST | /api/auth/refresh | 认证 | 续期 |
| GET | /api/auth/me | 认证 | 回显 token claim |
| GET | /api/public/hello | 公开 | 免 token |
| GET | /api/user/profile | 认证 | 任意登录用户 |
| GET | /api/user/admin-note | hasRole(ADMIN) | 方法级角色鉴权 |
| GET | /api/admin/dashboard | hasRole(ADMIN) | URL 级鉴权 |
| GET | /api/orders | order:read | 订单列表 |
| POST | /api/orders | order:write | 下单（写审计） |
| GET | /api/admin/users | admin:manage | 用户管理 |
| GET | /api/rbac/matrix | admin:manage | 权限矩阵 |
| GET | /api/audit/logs | audit:read | 审计日志 |
| POST | /oauth2/token | client 认证 | OAuth2 取 token |
| POST | /oauth2/introspect | client 认证 | 校验 token |

## 6. 验证结果（真实执行）

### 6.1 测试

```
Tests run: 30, Failures: 0, Errors: 0, Skipped: 0
  JwtFlowIntegrationTest       13
  JwtTokenProviderTest          5
  CaptchaServiceTest            5
  LoginAttemptServiceTest       4
  SlidingWindowRateLimiterTest  3
```

### 6.2 验证码

```
GET /api/auth/captcha   -> 200  {"captchaId":"e63a7e68-...","imageBase64":"iVBORw0..."(约 5KB)}
不带验证码登录           -> 400  "验证码错误或已过期，请刷新后重试"
验证码填错               -> 400  同上
同一 captchaId 用两次    -> 第一次 200，第二次 400（一次性）
```

### 6.3 限流

单 IP 连续发登录请求（含此前已用掉的次数），第 9 次开始转 429：

```
 1..8   -> 400（验证码错）
 9..12  -> 429
响应头: Retry-After: 50
响应体: {"status":429,"message":"请求过于频繁（/api/auth/login 限制 10 次/分钟），请 50 秒后再试"}
```

### 6.4 OAuth2

```
POST /oauth2/token (Basic demo-client:demo-secret, grant_type=client_credentials)
-> 200 {"access_token":"eyJraWQiOiIwMTZhMDdiZS0...","token_type":"Bearer","expires_in":3599,"scope":"read"}

POST /oauth2/introspect (token=上面那个)
-> 200 {"active":true,"sub":"demo-client","scope":"read","client_id":"demo-client","token_type":"Bearer"}
```

### 6.5 控制台点击（无头 Chrome 真实点击，17 项符合预期）

| 操作 | 结果 |
| --- | --- |
| alice 登录 | 200，角色 ROLE_USER，权限 user:read / order:read |
| alice 看订单 / 下单 / 用户管理 / 权限矩阵 / 审计 | 200 / **403** / **403** / **403** / **403** |
| bob 登录 | 200，角色 ROLE_ADMIN+ROLE_USER，5 个权限点全有 |
| bob 看订单 / 下单 / 用户管理 / 权限矩阵 / 审计 | 全 200，下单后审计表新增 `ORDER_CREATE` |
| 不带 token / 篡改 payload | 401 / 401（签名不匹配） |
| 过期 token | 先 200，3 秒后 401 `token 已过期` |
| OAuth2 取 token / 校验 | 200 / 200 `active:true` |

审计表实际内容（控制台读取 `/api/audit/logs`）：

```
15:35:34  bob        ORDER_CREATE   RbacDemoController.createOrder(..)
15:35:32  bob        LOGIN_SUCCESS  roles=[ROLE_ADMIN, ROLE_USER]
15:35:32  alice      ACCESS_DENIED  GET /api/admin/users
15:35:31  alice      ACCESS_DENIED  GET /api/rbac/matrix
15:35:28  anonymous  AUTH_REQUIRED  未认证：请求头缺少 Authorization: Bearer <token>
```

> 说明：自动化那次实例为了能脚本化登录关掉了验证码，所以「验证码填错」被放行；该场景已在默认配置下用 curl 验证为 400（见 6.2）。

## 7. 上生产还要补什么

1. **验证码**：分布式部署答案放 Redis 并绑定 session/设备指纹；不要打印答案到日志。
2. **限流**：换 Redis 全局限流（网关层更好），按用户 + IP + 接口多维限流。
3. **锁定策略**：加失败后延迟递增、验证码升级，避免被恶意锁定（DoS 受害者账号）。
4. **RBAC**：角色/权限落库支持动态授权，注意缓存失效。
5. **审计**：落只追加表（或 Kafka → 数仓），记录 before/after，防篡改，敏感字段脱敏。
6. **OAuth2**：密钥持久化（JWK 存库）、按客户端配 scope/限流、开启 PKCE 与 rotate refresh token。
7. **通用**：`jwt.secret` 走环境变量/KMS；HTTPS；控制台与 Swagger 只在 dev profile 开放；前端 token 别放 localStorage。
