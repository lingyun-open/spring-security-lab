package com.example.securitylab.controller;

import com.example.securitylab.audit.AuditEvent;
import com.example.securitylab.audit.AuditService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * 审计日志查询。只有 audit:read 权限能看（ADMIN、AUDITOR）。
 */
@Tag(name = "4. 审计日志", description = "登录、越权、限流等安全事件留痕")
@RestController
@RequestMapping("/api/audit")
@PreAuthorize("hasAuthority('audit:read')")
public class AuditController {

    private final AuditService auditService;

    public AuditController(AuditService auditService) {
        this.auditService = auditService;
    }

    @Operation(summary = "查看审计日志", description = "按时间倒序，默认 20 条，最多 500 条")
    @GetMapping("/logs")
    public Map<String, Object> logs(@RequestParam(defaultValue = "20") int limit) {
        List<AuditEvent> events = auditService.recent(limit);
        return Map.of(
                "total", auditService.size(),
                "returned", events.size(),
                "events", events
        );
    }
}
