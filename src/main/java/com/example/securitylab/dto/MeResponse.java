package com.example.securitylab.dto;

import java.time.Instant;
import java.util.List;

/**
 * 用当前 token 换回的自身信息，方便肉眼确认 payload 里到底装了什么。
 */
public record MeResponse(
        String username,
        List<String> roles,
        String issuer,
        Instant issuedAt,
        Instant expiresAt,
        long expiresInSeconds,
        String tokenId
) {
}
