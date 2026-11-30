package com.example.securitylab.audit;

import java.time.Instant;

/**
 * 一条审计记录：谁、什么时候、从哪个 IP、做了什么、成功没有。
 */
public record AuditEvent(
        long id,
        Instant time,
        String username,
        String action,
        String detail,
        String ip,
        boolean success
) {
}
