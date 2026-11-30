package com.example.securitylab.jwt;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;

/**
 * JWT 签发与解析的唯一入口。
 *
 * <p>一个 JWT 由三部分组成：header.payload.signature
 * <ul>
 *   <li>header：算法，如 {"alg":"HS256"}</li>
 *   <li>payload：claim，如 sub / iss / iat / exp / roles</li>
 *   <li>signature：用密钥对前两段做 HMAC，防篡改（不加密，payload 是明文可解码的）</li>
 * </ul>
 */
@Component
public class JwtTokenProvider {

    private final JwtProperties properties;
    private final SecretKey key;

    public JwtTokenProvider(JwtProperties properties) {
        this.properties = properties;
        byte[] secretBytes = properties.getSecret().getBytes(StandardCharsets.UTF_8);
        if (secretBytes.length < 32) {
            throw new IllegalStateException("jwt.secret 至少需要 32 字节（256bit），当前 " + secretBytes.length + " 字节");
        }
        this.key = Keys.hmacShaKeyFor(secretBytes);
    }

    /** 使用默认有效期签发 */
    public String createToken(String username, List<String> roles) {
        return createToken(username, roles, properties.getExpirationSeconds());
    }

    /**
     * 签发 token。
     *
     * @param ttlSeconds 有效期（秒），必须 > 0
     */
    public String createToken(String username, List<String> roles, long ttlSeconds) {
        if (ttlSeconds <= 0) {
            throw new IllegalArgumentException("ttlSeconds 必须大于 0");
        }
        Instant now = Instant.now();
        return Jwts.builder()
                .subject(username)                                  // sub：token 归属人
                .issuer(properties.getIssuer())                     // iss：签发者，解析时校验
                .issuedAt(Date.from(now))                           // iat：签发时间
                .expiration(Date.from(now.plusSeconds(ttlSeconds))) // exp：过期时间
                .id(UUID.randomUUID().toString())                   // jti：唯一 id，便于做黑名单/重放控制
                .claim("roles", roles)                              // 自定义 claim：角色
                .signWith(key, Jwts.SIG.HS256)                      // 用 HS256 签名
                .compact();
    }

    /**
     * 校验签名 + issuer + 过期时间，并返回 payload。
     *
     * @throws io.jsonwebtoken.ExpiredJwtException token 过期
     * @throws JwtException                        签名不对、格式错误、issuer 不匹配等
     */
    public Claims parse(String token) {
        Jws<Claims> jws = Jwts.parser()
                .verifyWith(key)
                .requireIssuer(properties.getIssuer())
                .build()
                .parseSignedClaims(token);
        return jws.getPayload();
    }

    /** 从 payload 中取角色，统一成 Spring Security 的 authority 形式（ROLE_XXX） */
    @SuppressWarnings("unchecked")
    public List<String> extractRoles(Claims claims) {
        Object raw = claims.get("roles");
        if (raw instanceof List<?> list) {
            return list.stream().map(String::valueOf).toList();
        }
        return List.of();
    }

    public long defaultExpirationSeconds() {
        return properties.getExpirationSeconds();
    }
}
