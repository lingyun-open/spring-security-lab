package com.example.securitylab.ratelimit;

import com.example.securitylab.audit.AuditActions;
import com.example.securitylab.audit.AuditService;
import com.example.securitylab.dto.ErrorResponse;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;

/**
 * 登录/验证码接口的单 IP 限流。超限返回 429 + Retry-After，并写审计。
 * 放在认证过滤器之前：连 token 都不用解析就能挡掉洪水请求。
 */
@Component
public class RateLimitFilter extends OncePerRequestFilter {

    private static final Duration WINDOW = Duration.ofMinutes(1);

    private final SlidingWindowRateLimiter limiter;
    private final RateLimitProperties properties;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;

    public RateLimitFilter(SlidingWindowRateLimiter limiter, RateLimitProperties properties,
                           AuditService auditService, ObjectMapper objectMapper) {
        this.limiter = limiter;
        this.properties = properties;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {

        if (!properties.isEnabled()) {
            chain.doFilter(request, response);
            return;
        }

        String path = request.getRequestURI();
        int limit = limitFor(path);
        if (limit <= 0) {
            chain.doFilter(request, response);
            return;
        }

        String ip = AuditService.clientIp(request);
        String key = path + "|" + ip;

        if (!limiter.tryAcquire(key, limit, WINDOW)) {
            long retryAfter = limiter.retryAfterSeconds(key, WINDOW);
            auditService.record(AuditActions.RATE_LIMITED,
                    path + " 超过 " + limit + " 次/分钟", "anonymous", ip, false);

            response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
            response.setHeader("Retry-After", String.valueOf(retryAfter));
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.setCharacterEncoding("UTF-8");
            objectMapper.writeValue(response.getWriter(), ErrorResponse.of(HttpStatus.TOO_MANY_REQUESTS,
                    "请求过于频繁（" + path + " 限制 " + limit + " 次/分钟），请 " + retryAfter + " 秒后再试",
                    path));
            return;
        }

        chain.doFilter(request, response);
    }

    private int limitFor(String path) {
        return switch (path) {
            case "/api/auth/login" -> properties.getLoginPerMinute();
            case "/api/auth/captcha" -> properties.getCaptchaPerMinute();
            default -> -1;
        };
    }
}
