# Spring Security Lab

一个用来练手的安全实验场：Spring Boot 3.3 + Spring Security 6 + jjwt 0.12，
把「登录 → 签发 JWT → 校验 → 角色鉴权 → 401/403」这条链路完整跑通，并内置了攻击/异常场景的验证入口。

适合当学习模板：想加 OAuth2 登录、图形验证码、限流、RBAC、审计日志，都可以直接在这个骨架上长。

> 仓库：<https://github.com/lingyun-open/spring-security-lab>

## 1. 环境

| 项 | 版本 |
| --- | --- |
| JDK | 21（Temurin） |
| Maven | 3.9.16 |
| Spring Boot | 3.3.5 |
| Spring Security | 6.3.x |
| jjwt | 0.12.6 |
| springdoc-openapi | 2.6.0（Swagger UI） |

## 2. 三种测试入口（启动后直接点）

启动 `java -jar target/spring-security-lab-1.0.0.jar`，然后任选：

### ① 内置测试控制台（推荐，一键跑完全流程）

**<http://localhost:8080/>**

页面左边是"登录 → 正常链路 → 异常链路"三组按钮，右边实时显示状态码、耗时、期望值判定（✓/✗）和响应 JSON。
点「登录 alice」「登录 bob」后 token 自动保存，后续请求自动带 `Authorization` 头；点「篡改 payload」「过期 token」会现场构造坏请求，直接看到 401 是怎么来的。
纯静态页面（`src/main/resources/static/index.html`），不依赖任何外部 CDN。

### ② Swagger UI（按接口调，适合逐个验证参数）

**<http://localhost:8080/swagger-ui.html>**

使用顺序：`POST /api/auth/login` → Execute → 复制返回的 `accessToken` → 点右上角 **Authorize** → 粘贴 token 原文（**不要自己加 `Bearer ` 前缀**，Swagger 会加）→ 再调其它接口。

### ③ requests.http（IDEA / VS Code 里点绿色箭头）

项目根目录 `requests.http`，13 个请求按"正常 → 异常"排好序。
IDEA 直接点请求左侧 ▶；VS Code 装 REST Client 插件后点 `Send Request`。登录后把 `@token` 变量替换成返回的 accessToken 即可。

> 说明：README 里的接口路径是文档，点它是不会发请求的；要"点一下就发"，用上面三个入口。

## 3. 目录结构

```
src/main/java/com/example/securitylab/
├── SecurityLabApplication.java         启动类（@ConfigurationPropertiesScan）
├── config/
│   ├── SecurityConfig.java             过滤链、密码编码器、内存用户、AuthenticationManager
│   ├── OpenApiConfig.java              Swagger 的 bearerAuth 配置
│   ├── RestAuthenticationEntryPoint.java  未认证 -> 401 JSON
│   ├── RestAccessDeniedHandler.java       权限不足 -> 403 JSON
│   └── GlobalExceptionHandler.java        登录失败/参数校验 -> 统一 JSON
├── jwt/
│   ├── JwtProperties.java              jwt.* 配置绑定
│   ├── JwtTokenProvider.java           ★ 签发 + 验签（核心）
│   └── JwtAuthenticationFilter.java    ★ 每请求解析 Bearer token 写入 SecurityContext
├── controller/
│   ├── AuthController.java             /api/auth/login、/refresh、/me
│   └── DemoController.java             公开/用户/管理员 三类受保护接口
└── dto/                                LoginRequest/LoginResponse/MeResponse/ErrorResponse

src/main/resources/
├── application.yml                     jwt.*、springdoc.*
└── static/index.html                   ★ 测试控制台（http://localhost:8080/）

src/test/java/...
├── jwt/JwtTokenProviderTest.java       签发、过期、篡改、换密钥、密钥过短
└── JwtFlowIntegrationTest.java         端到端：登录 -> 带 token 访问 -> 权限分支

requests.http                           13 个可直接运行的请求
```

## 4. 核心设计（对照代码看）

**① 为什么是 stateless**
`SecurityConfig` 里 `SessionCreationPolicy.STATELESS` + 关闭 csrf/formLogin/httpBasic。
服务端不存 Session，每个请求都靠 token 自证身份，天然适合多实例部署和前后端分离。

**② JWT 里放了什么**
```
header  : {"alg":"HS256"}
payload : {"sub":"alice","iss":"spring-security-lab","iat":...,"exp":...,"jti":"...","roles":["ROLE_USER"]}
signature: HMAC-SHA256(header.payload, secret)
```
注意 payload 只是 Base64URL 编码，**不是加密**，任何人都能解开看。所以绝对不要放密码、手机号、身份证等敏感信息。它的安全性来自 signature：改了任何一位，验签就失败。

**③ 过滤器做了什么**
`JwtAuthenticationFilter extends OncePerRequestFilter`：
1. 取 `Authorization: Bearer xxx`，没有就放行（由后面的规则决定是否 401）
2. `JwtTokenProvider.parse()` 校验签名、issuer、exp
3. 通过则构造 `UsernamePasswordAuthenticationToken(subject, null, authorities)` 放进 `SecurityContext`
4. 失败**不抛异常**，只把原因写进 request attribute，交给 EntryPoint 统一输出 401 JSON

失败原因统一处理是为了响应体格式一致（否则 Spring 默认会返回 HTML 或跳登录页）。

**④ 过滤器顺序**
`addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class)`
必须排在授权判断之前，否则 `authorizeHttpRequests` 执行时 SecurityContext 还是空的。

**⑤ 401 和 403 的区别**
- 401 = 你是谁我不知道（没 token / token 无效 / 过期）→ `RestAuthenticationEntryPoint`
- 403 = 我知道你是谁，但你没权限 → `RestAccessDeniedHandler`

**⑥ 权限两道关**
- URL 级：`.requestMatchers("/api/admin/**").hasRole("ADMIN")`
- 方法级：`@PreAuthorize("hasRole('ADMIN')")`（需 `@EnableMethodSecurity`）

`hasRole("ADMIN")` 实际匹配的是 authority 字符串 `ROLE_ADMIN`，所以 token 里存的就是 `ROLE_USER` / `ROLE_ADMIN`。

## 5. 运行

```bash
git clone https://github.com/lingyun-open/spring-security-lab.git
cd spring-security-lab

mvn clean package          # 12 个测试全部通过
java -jar target/spring-security-lab-1.0.0.jar
```

或者直接在 IDE 里运行 `SecurityLabApplication`。

启动后访问：<http://localhost:8080/>（控制台）或 <http://localhost:8080/swagger-ui.html>（Swagger）。

演示账号（内存用户，`SecurityConfig#userDetailsService`，密码 BCrypt 存储）：

| 用户名 | 密码 | 角色 |
| --- | --- | --- |
| alice | alice123 | ROLE_USER |
| bob | admin123 | ROLE_ADMIN, ROLE_USER |

## 6. 接口清单

| 方法 | 路径 | 权限 | 说明 |
| --- | --- | --- | --- |
| POST | /api/auth/login | 公开 | 登录换 token，body 可带 `ttlSeconds`（仅演示过期） |
| POST | /api/auth/refresh | 需认证 | 用有效 token 换新 token |
| GET | /api/auth/me | 需认证 | 回显当前 token 的 claim |
| GET | /api/public/hello | 公开 | 免 token |
| GET | /api/user/profile | 需认证 | 任意登录用户 |
| GET | /api/user/admin-note | @PreAuthorize ADMIN | 方法级鉴权 |
| GET | /api/admin/dashboard | hasRole(ADMIN) | URL 级鉴权 |

以上接口都可直接在 <http://localhost:8080/swagger-ui.html> 里 Try it out。

## 7. 验证过程（真实执行结果）

### 7.1 单元 + 集成测试

```
Tests run: 12, Failures: 0, Errors: 0, Skipped: 0
  JwtFlowIntegrationTest   7 个
  JwtTokenProviderTest     5 个
```

### 7.2 控制台点击验证（无头 Chrome 真实点击，11/11 通过）

| 点击的按钮 | 实际结果 | 判定 |
| --- | --- | --- |
| 登录 alice | 200，token 自动保存，payload 解码显示 ROLE_USER | ✓ |
| 我的资料 | 200 `你好 alice，你已通过 JWT 认证` | ✓ |
| 管理员面板（alice） | 403 `权限不足…` | ✓ |
| 查看 token claim | 200 回显 sub/roles/iss/iat/exp/jti | ✓ |
| 篡改 payload | 401 `JWT signature does not match…` | ✓ |
| 不带 token | 401 `未认证：请求头缺少 Authorization…` | ✓ |
| 密码错误 | 401 `用户名或密码错误` | ✓ |
| 登录 bob | 200，角色 ROLE_ADMIN+ROLE_USER | ✓ |
| 管理员面板（bob） | 200 `{"secretMetric":42,"operator":"bob"}` | ✓ |
| 方法级鉴权（bob） | 200 `@PreAuthorize 放行…` | ✓ |
| 过期 token | 先 200，等 3 秒后 401 `token 已过期（exp=…）` | ✓ |

页面运行期间无 JS 报错。

### 7.3 手工 curl 关键输出

**不带 token → 401**
```json
{"status":401,"error":"Unauthorized","message":"未认证：请求头缺少 Authorization: Bearer <token>","path":"/api/user/profile","timestamp":"..."}
```

**登录成功 → 拿到 token**
```json
{"tokenType":"Bearer","accessToken":"eyJhbGciOiJIUzI1NiJ9...","expiresInSeconds":3600,"username":"alice","roles":["ROLE_USER"]}
```

payload 解开后：
```json
{"sub":"alice","iss":"spring-security-lab","iat":1796020487,"exp":1796024087,"jti":"b6e86492-...","roles":["ROLE_USER"]}
```

**普通用户访问管理员接口 → 403**
```json
{"status":403,"error":"Forbidden","message":"权限不足：当前账号没有访问该资源的角色","path":"/api/admin/dashboard","timestamp":"..."}
```

**篡改 / 过期 / 头格式错误 → 均 401**
```json
{"status":401,"message":"token 无效：JWT signature does not match locally computed signature. ..."}
{"status":401,"message":"token 已过期（exp=Mon Nov 30 14:55:15 CST 2026）"}
{"status":401,"message":"Authorization 头格式错误，应为 'Bearer <token>'"}
```

## 8. 上生产还需要补什么

这个 demo 刻意只保留认证主线，真实项目还要加：

1. **密钥管理**：`jwt.secret` 从环境变量/KMS 注入，定期轮换；多实例必须一致。
2. **refresh token**：access token 建议 15~30 分钟，另发长效 refresh token（可存库、可吊销），现在 `/refresh` 是简化版滑动续期。
3. **主动登出/吊销**：JWT 无状态，登出只能靠短 exp + 黑名单（Redis 存 jti 到 exp 过期）。
4. **敏感操作再校验**：改密码等操作用旧密码二次确认，不能只凭 token。
5. **HTTPS**：token 一旦明文传输就等于泄露；前端不要存 localStorage，优先 httpOnly cookie 或内存。
6. **限流**：`/api/auth/login` 必须限流 + 失败次数锁定，防撞库。
7. **claims 别滥用**：roles 放 token 里会导致改权限不即时生效（要等 token 过期），对权限敏感的系统改成每次查库/缓存。
8. **Swagger / 控制台**：`springdoc` 和 `static/index.html` 只在 dev 环境开放，生产应通过 profile 关掉，避免暴露接口清单。
