package com.example.securitylab.dto;

import java.util.List;

/**
 * 登录成功响应。accessToken 交给客户端保存（前端一般存内存 + refresh token，别塞 localStorage）。
 * permissions 是由角色实时换算出来的权限点，不是 token 里带的。
 */
public record LoginResponse(
        String tokenType,
        String accessToken,
        long expiresInSeconds,
        String username,
        List<String> roles,
        List<String> permissions
) {
}
