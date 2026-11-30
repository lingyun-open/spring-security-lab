package com.example.securitylab.audit;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 审计日志：内存环形缓冲（最近 500 条）+ 独立 AUDIT logger 输出。
 *
 * <p>生产环境应落库/发消息队列，并保证只追加、不可改；这里为了 demo 零依赖，用内存 + 日志双写。
 */
@Service
public class AuditService {

    private static final int MAX_EVENTS = 500;
    private static final Logger auditLogger = LoggerFactory.getLogger("AUDIT");

    private final Deque<AuditEvent> events = new ConcurrentLinkedDeque<>();
    private final AtomicLong sequence = new AtomicLong();

    /** 用当前登录人和当前请求 IP 记录 */
    public void record(String action, String detail, boolean success) {
        record(action, detail, currentUsername(), currentIp(), success);
    }

    /** 显式指定主体，供过滤器等拿不到 SecurityContext 的场景使用 */
    public void record(String action, String detail, String username, String ip, boolean success) {
        AuditEvent event = new AuditEvent(sequence.incrementAndGet(), Instant.now(),
                username == null ? "anonymous" : username, action, detail, ip, success);
        events.addFirst(event);
        while (events.size() > MAX_EVENTS) {
            events.pollLast();
        }
        auditLogger.info("action={} user={} success={} ip={} detail={}",
                event.action(), event.username(), success, event.ip(), detail);
    }

    /** 最近的审计记录，按时间倒序 */
    public List<AuditEvent> recent(int limit) {
        int size = Math.max(1, Math.min(limit, MAX_EVENTS));
        List<AuditEvent> result = new ArrayList<>(size);
        for (AuditEvent event : events) {
            if (result.size() >= size) {
                break;
            }
            result.add(event);
        }
        return result;
    }

    public int size() {
        return events.size();
    }

    public static String clientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        String realIp = request.getHeader("X-Real-IP");
        if (realIp != null && !realIp.isBlank()) {
            return realIp;
        }
        return request.getRemoteAddr();
    }

    private static String currentUsername() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || authentication instanceof AnonymousAuthenticationToken) {
            return "anonymous";
        }
        return authentication.getName();
    }

    private static String currentIp() {
        RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
        if (attributes instanceof ServletRequestAttributes servletAttributes) {
            return clientIp(servletAttributes.getRequest());
        }
        return "-";
    }
}
