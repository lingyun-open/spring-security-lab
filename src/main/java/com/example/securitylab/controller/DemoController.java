package com.example.securitylab.controller;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * 权限演示用接口：
 *   /api/public/hello   谁都能访问
 *   /api/user/profile   只要认证（有合法 token）就能访问
 *   /api/admin/dashboard 需要 ROLE_ADMIN（URL 规则控制）
 *   /api/user/admin-note 需要 ROLE_ADMIN（@PreAuthorize 方法级控制）
 */
@Tag(name = "2. 业务接口", description = "公开 / 登录用户 / 管理员 三级权限示例")
@RestController
@RequestMapping("/api")
public class DemoController {

    @Operation(summary = "公开接口", description = "permitAll，不带 token 也能访问")
    @GetMapping("/public/hello")
    public Map<String, Object> publicHello() {
        return Map.of(
                "message", "这是公开接口，不需要 token",
                "time", System.currentTimeMillis()
        );
    }

    @Operation(summary = "当前用户资料", description = "任意合法 token 可访问")
    @GetMapping("/user/profile")
    public Map<String, Object> profile(Authentication authentication) {
        List<String> roles = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();
        return Map.of(
                "message", "你好 " + authentication.getName() + "，你已通过 JWT 认证",
                "username", authentication.getName(),
                "roles", roles
        );
    }

    @Operation(summary = "管理员面板", description = "URL 规则 hasRole('ADMIN')，普通用户返回 403")
    @GetMapping("/admin/dashboard")
    public Map<String, Object> adminDashboard(Authentication authentication) {
        return Map.of(
                "message", "管理员面板（URL 规则 /api/admin/** -> hasRole('ADMIN')）",
                "operator", authentication.getName(),
                "secretMetric", 42
        );
    }

    /** 同一路径前缀下，用注解再收窄权限，演示方法级鉴权 */
    @Operation(summary = "方法级鉴权示例", description = "@PreAuthorize('hasRole(''ADMIN'')')，与 URL 规则相互独立")
    @GetMapping("/user/admin-note")
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, Object> adminNote(Authentication authentication) {
        return Map.of(
                "message", "@PreAuthorize 放行：只有 ADMIN 能看到这条笔记",
                "operator", authentication.getName()
        );
    }
}
