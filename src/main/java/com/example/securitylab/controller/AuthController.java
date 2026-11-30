package com.example.securitylab.controller;

import com.example.securitylab.audit.AuditActions;
import com.example.securitylab.audit.AuditService;
import com.example.securitylab.auth.AccountLockedException;
import com.example.securitylab.auth.LoginAttemptService;
import com.example.securitylab.captcha.Captcha;
import com.example.securitylab.captcha.CaptchaProperties;
import com.example.securitylab.captcha.CaptchaService;
import com.example.securitylab.dto.LoginRequest;
import com.example.securitylab.dto.LoginResponse;
import com.example.securitylab.dto.MeResponse;
import com.example.securitylab.jwt.JwtProperties;
import com.example.securitylab.jwt.JwtTokenProvider;
import com.example.securitylab.rbac.RbacService;
import io.jsonwebtoken.Claims;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

@Tag(name = "1. 认证", description = "验证码、登录换取 token、续期、查看 token 内容")
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthenticationManager authenticationManager;
    private final JwtTokenProvider tokenProvider;
    private final JwtProperties jwtProperties;
    private final CaptchaService captchaService;
    private final CaptchaProperties captchaProperties;
    private final LoginAttemptService loginAttemptService;
    private final AuditService auditService;
    private final RbacService rbacService;

    public AuthController(AuthenticationManager authenticationManager,
                          JwtTokenProvider tokenProvider,
                          JwtProperties jwtProperties,
                          CaptchaService captchaService,
                          CaptchaProperties captchaProperties,
                          LoginAttemptService loginAttemptService,
                          AuditService auditService,
                          RbacService rbacService) {
        this.authenticationManager = authenticationManager;
        this.tokenProvider = tokenProvider;
        this.jwtProperties = jwtProperties;
        this.captchaService = captchaService;
        this.captchaProperties = captchaProperties;
        this.loginAttemptService = loginAttemptService;
        this.auditService = auditService;
        this.rbacService = rbacService;
    }

    /**
     * 取一张图形验证码。答案只留在服务端，前端只拿到 id + 图片。
     */
    @Operation(summary = "获取图形验证码", description = "返回 captchaId 与 base64 PNG，一次性使用，过期需重新获取")
    @GetMapping("/captcha")
    public Captcha captcha() {
        return captchaService.issue().captcha();
    }

    /**
     * 登录：验证码 → 锁定检查 → 用户名密码 → 签发 JWT。
     */
    @Operation(summary = "登录", description = "需先取验证码。演示账号：alice/alice123、bob/admin123、auditor/audit123")
    @PostMapping("/login")
    public LoginResponse login(@Valid @RequestBody LoginRequest request, HttpServletRequest httpRequest) {
        String ip = AuditService.clientIp(httpRequest);

        // 1) 图形验证码：挡住脚本撞库的第一道
        if (captchaProperties.isEnabled() && !captchaService.verify(request.captchaId(), request.captchaCode())) {
            auditService.record(AuditActions.CAPTCHA_FAILURE,
                    "验证码错误或已过期 user=" + request.username(), request.username(), ip, false);
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "验证码错误或已过期，请刷新后重试");
        }

        // 2) 连续失败锁定
        try {
            loginAttemptService.assertNotLocked(request.username());
        } catch (AccountLockedException ex) {
            auditService.record(AuditActions.ACCOUNT_LOCKED, ex.getMessage(), request.username(), ip, false);
            throw ex;
        }

        // 3) 用户名密码
        Authentication authentication;
        try {
            authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(request.username(), request.password()));
        } catch (BadCredentialsException ex) {
            int failures = loginAttemptService.onFailure(request.username());
            auditService.record(AuditActions.LOGIN_FAILURE,
                    "密码错误，连续失败 " + failures + " 次", request.username(), ip, false);
            throw ex;
        }

        loginAttemptService.onSuccess(request.username());

        List<String> roles = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();
        List<String> permissions = List.copyOf(rbacService.permissionsOf(roles));

        long ttl = resolveTtl(request.ttlSeconds());
        String token = tokenProvider.createToken(authentication.getName(), roles, ttl);

        auditService.record(AuditActions.LOGIN_SUCCESS, "roles=" + roles, authentication.getName(), ip, true);

        return new LoginResponse("Bearer", token, ttl, authentication.getName(), roles, permissions);
    }

    /**
     * 用当前有效 token 换一个新 token（滑动续期）。生产环境建议改成 refresh token 机制。
     */
    @Operation(summary = "续期", description = "用当前有效 token 换一个新 token（需先 Authorize）")
    @PostMapping("/refresh")
    public LoginResponse refresh(Authentication authentication) {
        List<String> roles = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .filter(authority -> authority.startsWith("ROLE_"))
                .toList();
        List<String> permissions = List.copyOf(rbacService.permissionsOf(roles));
        long ttl = jwtProperties.getExpirationSeconds();
        String token = tokenProvider.createToken(authentication.getName(), roles, ttl);
        return new LoginResponse("Bearer", token, ttl, authentication.getName(), roles, permissions);
    }

    /**
     * 查看当前 token 的 payload（不查库，纯解码已验签的 claim）。
     */
    @Operation(summary = "查看当前 token 的 claim", description = "回显 sub / roles / iss / iat / exp / jti")
    @GetMapping("/me")
    public MeResponse me(Authentication authentication, HttpServletRequest request) {
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        Claims claims = tokenProvider.parse(header.substring(7).trim());

        Instant issuedAt = claims.getIssuedAt().toInstant();
        Instant expiresAt = claims.getExpiration().toInstant();

        return new MeResponse(
                claims.getSubject(),
                tokenProvider.extractRoles(claims),
                claims.getIssuer(),
                issuedAt,
                expiresAt,
                Duration.between(Instant.now(), expiresAt).toSeconds(),
                claims.getId()
        );
    }

    private long resolveTtl(Integer requestedTtl) {
        if (requestedTtl == null) {
            return jwtProperties.getExpirationSeconds();
        }
        if (!jwtProperties.isAllowCustomTtl()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "当前未开启自定义有效期（jwt.allow-custom-ttl=false）");
        }
        if (requestedTtl < 1 || requestedTtl > 86400) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "ttlSeconds 取值范围 1~86400");
        }
        return requestedTtl;
    }
}
