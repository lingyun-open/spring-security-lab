package com.example.securitylab.controller;

import com.example.securitylab.dto.LoginRequest;
import com.example.securitylab.dto.LoginResponse;
import com.example.securitylab.dto.MeResponse;
import com.example.securitylab.jwt.JwtProperties;
import com.example.securitylab.jwt.JwtTokenProvider;
import io.jsonwebtoken.Claims;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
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

@Tag(name = "1. 认证", description = "登录换取 token、续期、查看 token 内容")
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthenticationManager authenticationManager;
    private final JwtTokenProvider tokenProvider;
    private final JwtProperties jwtProperties;

    public AuthController(AuthenticationManager authenticationManager,
                          JwtTokenProvider tokenProvider,
                          JwtProperties jwtProperties) {
        this.authenticationManager = authenticationManager;
        this.tokenProvider = tokenProvider;
        this.jwtProperties = jwtProperties;
    }

    /**
     * 登录：校验用户名密码 -> 签发 JWT。
     * 密码错误会抛 BadCredentialsException，由 GlobalExceptionHandler 转成 401。
     */
    @Operation(summary = "登录", description = "校验用户名密码，成功后返回 accessToken。演示账号：alice/alice123、bob/admin123。ttlSeconds 仅用于演示过期")
    @PostMapping("/login")
    public LoginResponse login(@Valid @RequestBody LoginRequest request) {
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.username(), request.password()));

        List<String> roles = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();

        long ttl = resolveTtl(request.ttlSeconds());
        String token = tokenProvider.createToken(authentication.getName(), roles, ttl);

        return new LoginResponse("Bearer", token, ttl, authentication.getName(), roles);
    }

    /**
     * 用当前有效 token 换一个新 token（滑动续期）。生产环境建议改成 refresh token 机制。
     */
    @Operation(summary = "续期", description = "用当前有效 token 换一个新 token（需先 Authorize）")
    @PostMapping("/refresh")
    public LoginResponse refresh(Authentication authentication) {
        List<String> roles = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();
        long ttl = jwtProperties.getExpirationSeconds();
        String token = tokenProvider.createToken(authentication.getName(), roles, ttl);
        return new LoginResponse("Bearer", token, ttl, authentication.getName(), roles);
    }

    /**
     * 查看当前 token 的 payload（不查库，纯解码已验签的 claim）。
     */
    @Operation(summary = "查看当前 token 的 claim", description = "回显 sub / roles / iss / iat / exp / jti，方便确认 payload 内容")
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
