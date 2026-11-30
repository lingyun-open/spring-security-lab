package com.example.securitylab.rbac;

import org.springframework.stereotype.Service;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * 角色 → 权限的映射（RBAC）。
 *
 * <p>关键设计：token 里只放角色（ROLE_*），权限在服务端每次请求现算。
 * 这样调整"角色有哪些权限"能立刻生效，不用等 token 过期。
 * 生产环境把这张表放数据库/配置中心，这里为了 demo 写死在内存。
 */
@Service
public class RbacService {

    private static final Map<String, Set<String>> ROLE_PERMISSIONS = Map.of(
            "ROLE_USER", Set.of("user:read", "order:read"),
            "ROLE_ADMIN", Set.of("user:read", "order:read", "order:write", "admin:manage", "audit:read"),
            "ROLE_AUDITOR", Set.of("user:read", "audit:read")
    );

    public Set<String> permissionsOf(String role) {
        return ROLE_PERMISSIONS.getOrDefault(role, Set.of());
    }

    public Set<String> permissionsOf(Collection<String> roles) {
        Set<String> permissions = new LinkedHashSet<>();
        for (String role : roles) {
            permissions.addAll(permissionsOf(role));
        }
        return permissions;
    }

    /** 角色 → 权限的只读视图，给控制台/文档用 */
    public Map<String, Set<String>> matrix() {
        return ROLE_PERMISSIONS;
    }
}
