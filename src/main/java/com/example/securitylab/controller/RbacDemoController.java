package com.example.securitylab.controller;

import com.example.securitylab.audit.Audited;
import com.example.securitylab.rbac.RbacService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * RBAC 演示：接口只认「权限点」，不认角色。
 *
 * <p>好处是加角色不用改代码：新增 ROLE_AUDITOR 只要在 RbacService 里给它配权限，
 * 这里的 hasAuthority 一行都不用动。
 */
@Tag(name = "3. RBAC 权限", description = "角色 → 权限点 → 接口，细粒度控制")
@RestController
@RequestMapping("/api")
public class RbacDemoController {

    private final RbacService rbacService;

    public RbacDemoController(RbacService rbacService) {
        this.rbacService = rbacService;
    }

    @Operation(summary = "查看订单", description = "需要权限点 order:read（USER/ADMIN 都有）")
    @GetMapping("/orders")
    @PreAuthorize("hasAuthority('order:read')")
    public Map<String, Object> listOrders(Authentication authentication) {
        return Map.of(
                "operator", authentication.getName(),
                "orders", List.of(
                        Map.of("id", "SO-1001", "amount", 128.00),
                        Map.of("id", "SO-1002", "amount", 59.90)
                )
        );
    }

    @Operation(summary = "创建订单", description = "需要权限点 order:write（只有 ADMIN）")
    @PostMapping("/orders")
    @PreAuthorize("hasAuthority('order:write')")
    @Audited("ORDER_CREATE")
    public Map<String, Object> createOrder(@RequestBody(required = false) Map<String, Object> body,
                                           Authentication authentication) {
        return Map.of(
                "orderId", "SO-" + UUID.randomUUID().toString().substring(0, 6).toUpperCase(),
                "item", body == null ? "未指定" : body.getOrDefault("item", "未指定"),
                "operator", authentication.getName(),
                "createdAt", Instant.now().toString()
        );
    }

    @Operation(summary = "用户管理", description = "需要权限点 admin:manage（只有 ADMIN）")
    @GetMapping("/admin/users")
    @PreAuthorize("hasAuthority('admin:manage')")
    public Map<String, Object> listUsers() {
        return Map.of(
                "users", List.of("alice", "bob", "auditor"),
                "hint", "注意这个接口在 /api/admin/** 下，URL 规则和权限点两道关同时生效"
        );
    }

    @Operation(summary = "权限矩阵", description = "查看角色与权限点的对应关系（只有 ADMIN）")
    @GetMapping("/rbac/matrix")
    @PreAuthorize("hasAuthority('admin:manage')")
    public Map<String, Set<String>> matrix() {
        return rbacService.matrix();
    }
}
