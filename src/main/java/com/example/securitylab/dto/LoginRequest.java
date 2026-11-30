package com.example.securitylab.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * 登录请求。ttlSeconds 仅用于演示"短有效期 token 过期"，生产环境应去掉。
 */
public record LoginRequest(
        @NotBlank(message = "username 不能为空") String username,
        @NotBlank(message = "password 不能为空") String password,
        Integer ttlSeconds
) {
}
