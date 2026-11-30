package com.example.securitylab;

import com.example.securitylab.captcha.CaptchaService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 端到端流程：验证码 -> 登录拿 token -> 带 token 访问 -> 权限与异常分支。
 *
 * <p>测试里关掉限流、把锁定阈值调高，避免用例互相干扰；
 * 限流与锁定的逻辑由 RateLimiter / LoginAttemptService 的单元测试覆盖。
 */
@SpringBootTest(properties = {
        "security-lab.rate-limit.enabled=false",
        "security-lab.login-lock.max-failures=1000"
})
@AutoConfigureMockMvc
class JwtFlowIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private CaptchaService captchaService;

    private String loginBody(String username, String password) {
        CaptchaService.Issued issued = captchaService.issue();
        return """
                {"username":"%s","password":"%s","captchaId":"%s","captchaCode":"%s"}
                """.formatted(username, password, issued.captcha().captchaId(), issued.code());
    }

    private String login(String username, String password) throws Exception {
        return mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginBody(username, password)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
    }

    private String token(String username, String password) throws Exception {
        return objectMapper.readTree(login(username, password)).get("accessToken").asText();
    }

    @Test
    void 密码错误返回401() throws Exception {
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginBody("alice", "wrong-password")))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("用户名或密码错误"));
    }

    @Test
    void 不带验证码直接登录会被拦() throws Exception {
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"alice","password":"alice123"}
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message", containsString("验证码")));
    }

    @Test
    void 验证码只能用一次() throws Exception {
        CaptchaService.Issued issued = captchaService.issue();
        String id = issued.captcha().captchaId();
        String code = issued.code();

        // 第一次正常通过
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"alice","password":"alice123","captchaId":"%s","captchaCode":"%s"}
                                """.formatted(id, code)))
                .andExpect(status().isOk());

        // 同一个 captchaId 再用一次必失败
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"alice","password":"alice123","captchaId":"%s","captchaCode":"%s"}
                                """.formatted(id, code)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void 不带token访问受保护接口返回401() throws Exception {
        mockMvc.perform(get("/api/user/profile"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void 公开接口无需token() throws Exception {
        mockMvc.perform(get("/api/public/hello"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").exists());
    }

    @Test
    void 登录返回角色与权限点() throws Exception {
        var json = objectMapper.readTree(login("alice", "alice123"));
        assertThat(json.get("roles").toString()).contains("ROLE_USER");
        assertThat(json.get("permissions").toString())
                .contains("order:read")
                .doesNotContain("order:write");
    }

    @Test
    void 普通用户带token可以访问profile但不能访问admin() throws Exception {
        String token = token("alice", "alice123");

        mockMvc.perform(get("/api/user/profile").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("alice"));

        mockMvc.perform(get("/api/admin/dashboard").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/user/admin-note").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isForbidden());
    }

    @Test
    void 管理员可以访问admin接口() throws Exception {
        String token = token("bob", "admin123");

        mockMvc.perform(get("/api/admin/dashboard").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.operator").value("bob"));

        mockMvc.perform(get("/api/user/admin-note").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk());
    }

    @Test
    void RBAC权限点生效_用户只能读订单不能下单() throws Exception {
        String token = token("alice", "alice123");

        mockMvc.perform(get("/api/orders").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/orders")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"item\":\"键盘\"}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void RBAC审计员能看日志但不能碰订单() throws Exception {
        String token = token("auditor", "audit123");

        mockMvc.perform(get("/api/audit/logs").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.events").isArray());

        mockMvc.perform(get("/api/orders").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/admin/users").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isForbidden());
    }

    @Test
    void 管理员下单会写审计日志() throws Exception {
        String token = token("bob", "admin123");

        mockMvc.perform(post("/api/orders")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"item\":\"显示器\"}"))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/audit/logs?limit=20").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.events[*].action", hasItem("ORDER_CREATE")))
                .andExpect(jsonPath("$.events[*].action", hasItem("LOGIN_SUCCESS")));
    }

    @Test
    void 伪造token返回401() throws Exception {
        mockMvc.perform(get("/api/user/profile")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer abc.def.ghi"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message", containsString("token 无效")));
    }

    @Test
    void me接口能返回token自身信息() throws Exception {
        String token = token("bob", "admin123");

        mockMvc.perform(get("/api/auth/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("bob"))
                .andExpect(jsonPath("$.roles[0]").exists())
                .andExpect(jsonPath("$.issuer").value("spring-security-lab"));
    }
}
