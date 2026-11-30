package com.example.securitylab.dto;

import java.util.List;

/**
 * 登录成功响应。accessToken 交给客户端保存（前端一般存内存 + refresh token，别塞 localStorage）。
 */
public record LoginResponse(
        String tokenType,
        String accessToken,
        long expiresInSeconds,
        String username,
        List<String> roles
) {
}
