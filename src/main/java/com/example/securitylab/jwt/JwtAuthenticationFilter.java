package com.example.securitylab.jwt;

import com.example.securitylab.rbac.RbacService;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * 每个请求进一次：把 Authorization: Bearer xxx 解析成 Authentication 放进 SecurityContext。
 *
 * <p>注意：这里失败不直接抛异常，只把原因写进 request attribute，
 * 交给 RestAuthenticationEntryPoint 统一输出 401 JSON，响应体格式才一致。
 */
@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    /** 解析失败原因，供 EntryPoint 读取 */
    public static final String AUTH_ERROR_ATTRIBUTE = "jwt.authError";

    private static final Logger log = LoggerFactory.getLogger(JwtAuthenticationFilter.class);

    private final JwtTokenProvider tokenProvider;
    private final RbacService rbacService;

    public JwtAuthenticationFilter(JwtTokenProvider tokenProvider, RbacService rbacService) {
        this.tokenProvider = tokenProvider;
        this.rbacService = rbacService;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {

        String header = request.getHeader(HttpHeaders.AUTHORIZATION);

        if (header == null || header.isBlank()) {
            // 没带 token，交给后面的授权规则判断（匿名请求也能过 permitAll 的接口）
            chain.doFilter(request, response);
            return;
        }

        if (!header.startsWith("Bearer ")) {
            request.setAttribute(AUTH_ERROR_ATTRIBUTE, "Authorization 头格式错误，应为 'Bearer <token>'");
            chain.doFilter(request, response);
            return;
        }

        String token = header.substring(7).trim();
        try {
            Claims claims = tokenProvider.parse(token);
            List<String> roles = tokenProvider.extractRoles(claims);

            // RBAC：token 里只有角色，权限在这里按角色现算，改权限不用重新登录
            List<SimpleGrantedAuthority> authorities = new ArrayList<>();
            roles.forEach(role -> authorities.add(new SimpleGrantedAuthority(role)));
            rbacService.permissionsOf(roles).forEach(p -> authorities.add(new SimpleGrantedAuthority(p)));

            // 认证信息来自 token 本身，所以凭证传 null，密码此刻已无意义
            UsernamePasswordAuthenticationToken authentication =
                    new UsernamePasswordAuthenticationToken(claims.getSubject(), null, authorities);
            authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));

            SecurityContextHolder.getContext().setAuthentication(authentication);
            log.debug("JWT 校验通过 user={} roles={} jti={}", claims.getSubject(), authorities, claims.getId());
        } catch (ExpiredJwtException e) {
            request.setAttribute(AUTH_ERROR_ATTRIBUTE, "token 已过期（exp=" + e.getClaims().getExpiration() + "）");
        } catch (JwtException | IllegalArgumentException e) {
            request.setAttribute(AUTH_ERROR_ATTRIBUTE, "token 无效：" + e.getMessage());
        }

        chain.doFilter(request, response);
    }
}
