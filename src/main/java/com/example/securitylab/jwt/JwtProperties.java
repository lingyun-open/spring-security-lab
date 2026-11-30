package com.example.securitylab.jwt;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * JWT 相关配置，对应 application.yml 中的 jwt.* 。
 */
@ConfigurationProperties(prefix = "jwt")
public class JwtProperties {

    /** 签名密钥（HS256 要求至少 32 字节） */
    private String secret;

    /** 签发者，解析时会校验，防止别的系统签发的 token 混进来 */
    private String issuer = "spring-security-lab";

    /** access token 默认有效期（秒） */
    private long expirationSeconds = 3600;

    /** 是否允许登录时自定义更短的 TTL（仅用于演示过期场景） */
    private boolean allowCustomTtl = false;

    public String getSecret() {
        return secret;
    }

    public void setSecret(String secret) {
        this.secret = secret;
    }

    public String getIssuer() {
        return issuer;
    }

    public void setIssuer(String issuer) {
        this.issuer = issuer;
    }

    public long getExpirationSeconds() {
        return expirationSeconds;
    }

    public void setExpirationSeconds(long expirationSeconds) {
        this.expirationSeconds = expirationSeconds;
    }

    public boolean isAllowCustomTtl() {
        return allowCustomTtl;
    }

    public void setAllowCustomTtl(boolean allowCustomTtl) {
        this.allowCustomTtl = allowCustomTtl;
    }
}
