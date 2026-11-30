package com.example.securitylab.captcha;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Component
@ConfigurationProperties(prefix = "security-lab.captcha")
public class CaptchaProperties {

    /** 是否强制登录必须带验证码 */
    private boolean enabled = true;

    /** 验证码有效期（秒） */
    private long ttlSeconds = 120;

    /** 验证码位数 */
    private int length = 4;

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public long getTtlSeconds() {
        return ttlSeconds;
    }

    public void setTtlSeconds(long ttlSeconds) {
        this.ttlSeconds = ttlSeconds;
    }

    public int getLength() {
        return length;
    }

    public void setLength(int length) {
        this.length = length;
    }
}
