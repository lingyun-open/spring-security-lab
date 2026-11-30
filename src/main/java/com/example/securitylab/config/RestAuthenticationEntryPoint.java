package com.example.securitylab.config;

import com.example.securitylab.audit.AuditActions;
import com.example.securitylab.audit.AuditService;
import com.example.securitylab.dto.ErrorResponse;
import com.example.securitylab.jwt.JwtAuthenticationFilter;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Component;

import java.io.IOException;

/**
 * 未认证（没有 token / token 无效 / token 过期）时返回 401 JSON。
 * Spring Security 默认会跳登录页，前后端分离项目必须换掉。
 */
@Component
public class RestAuthenticationEntryPoint implements AuthenticationEntryPoint {

    private final ObjectMapper objectMapper;
    private final AuditService auditService;

    public RestAuthenticationEntryPoint(ObjectMapper objectMapper, AuditService auditService) {
        this.objectMapper = objectMapper;
        this.auditService = auditService;
    }

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
                         AuthenticationException authException) throws IOException {
        Object detail = request.getAttribute(JwtAuthenticationFilter.AUTH_ERROR_ATTRIBUTE);
        String message = detail != null ? detail.toString() : "未认证：请求头缺少 Authorization: Bearer <token>";

        String action = detail == null ? AuditActions.AUTH_REQUIRED : AuditActions.TOKEN_INVALID;
        auditService.record(action, message, "anonymous", AuditService.clientIp(request), false);

        response.setStatus(HttpStatus.UNAUTHORIZED.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        objectMapper.writeValue(response.getWriter(),
                ErrorResponse.of(HttpStatus.UNAUTHORIZED, message, request.getRequestURI()));
    }
}
