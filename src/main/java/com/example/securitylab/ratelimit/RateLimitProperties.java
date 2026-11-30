package com.example.securitylab.ratelimit;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Component
@ConfigurationProperties(prefix = "security-lab.rate-limit")
public class RateLimitProperties {

    private boolean enabled = true;

    /** 单 IP 每分钟允许的登录请求数 */
    private int loginPerMinute = 10;

    /** 单 IP 每分钟允许获取验证码的次数 */
    private int captchaPerMinute = 30;

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public int getLoginPerMinute() {
        return loginPerMinute;
    }

    public void setLoginPerMinute(int loginPerMinute) {
        this.loginPerMinute = loginPerMinute;
    }

    public int getCaptchaPerMinute() {
        return captchaPerMinute;
    }

    public void setCaptchaPerMinute(int captchaPerMinute) {
        this.captchaPerMinute = captchaPerMinute;
    }
}
